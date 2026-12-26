// collection/tier.cpp
// tier.h 구현 + CollectionBlock 내장 기본값(matcher.h 에 선언, 책임은 이 모듈).
#include "tier.h"

namespace pawprint {

// ── CollectionBlock 기본값 ─────────────────────────────────────────────────

namespace {

// 억제 룰을 코드로 만들 때 쓰는 짧은 도우미. 값은 반드시 소문자로 넣는다.
RuleCondition Cond(const char* field, MatchOp op, std::initializer_list<const char*> values,
                   bool matchAll = false) {
    RuleCondition c;
    c.field = field;
    c.op = op;
    c.matchAll = matchAll;
    for (const char* v : values) c.values.emplace_back(v);
    return c;
}

}  // namespace

const char* TierName(Tier t) {
    switch (t) {
        case Tier::Alert:   return "alert";
        case Tier::Core:    return "core";
        case Tier::Context: return "context";
        case Tier::Drop:    return "drop";
    }
    return "drop";
}

void CollectionBlock::LoadDefaults() {
    // §6.2 등급표. T0 은 타입이 아니라 로컬 룰 매칭으로 정해지므로 표에 없다.
    tierByType.clear();
    for (const char* t : {"process_create", "process_terminate", "network_connect",
                          "dns_query", "registry_event", "process_access", "named_pipe",
                          "service_install", "scheduled_task", "auth_logon",
                          "wmi_activity", "script_block"}) {
        tierByType[t] = Tier::Core;
    }
    for (const char* t : {"image_load", "file_event", "thread_create"}) {
        tierByType[t] = Tier::Context;
    }
    fallbackTier = Tier::Drop;

    contextBeforeSec = 60;
    contextAfterSec = 120;
    uploadMode = UploadMode::Core;
    uploadIntervalMs = 5000;
    retentionHours = 24;
    contextRetentionHours = 72;
    dbMaxBytes = 1024ull * 1024 * 1024;

    // 기본 억제 3종(§6.2, 번들 2026.11.09-1 과 동기). 번들 collection.suppress 가 있으면 통째로 대체된다.
    suppress.clear();
    {
        // 윈도우 시스템 디렉터리 모듈 image_load — 전송량의 대부분을 차지하는 노이즈.
        // image_load 에는 signature_status 가 붙지 않으므로(11-09 실측) 경로 기반.
        // .sys 는 PAW-C-0002(드라이버 로드 승격)를 살리기 위해 제외한다.
        LocalRule r;
        r.id = "SUP-0001";
        r.name = "윈도우 시스템 모듈 로드 억제";
        r.eventType = "image_load";
        ConditionGroup g;
        g.push_back(Cond("module_path", MatchOp::StartsWith,
                         {"c:\\windows\\system32\\", "c:\\windows\\syswow64\\",
                          "c:\\windows\\winsxs\\", "c:\\windows\\uus\\"}));
        r.when.push_back(std::move(g));
        ConditionGroup u;
        u.push_back(Cond("module_path", MatchOp::EndsWith, {".sys"}));
        r.unless.push_back(std::move(u));
        suppress.push_back(std::move(r));
    }
    {
        // System 프로세스(pid 4) 발신 이벤트 — 커널 자체 활동으로 조사 가치가 낮다.
        LocalRule r;
        r.id = "SUP-0002";
        r.name = "System(pid 4) 발신 이벤트 억제";
        r.eventType = "";  // 모든 타입
        ConditionGroup g;
        g.push_back(Cond("pid", MatchOp::Equals, {"4"}));
        r.when.push_back(std::move(g));
        suppress.push_back(std::move(r));
    }
    {
        // Edge 업데이터의 자기 디렉터리 쓰기 — 업데이트 한 번에 수만 건(11-09 실측 2.5만).
        LocalRule r;
        r.id = "SUP-0003";
        r.name = "Edge 업데이터 자체 디렉터리 쓰기 억제";
        r.eventType = "file_event";
        ConditionGroup g;
        g.push_back(Cond("file_path", MatchOp::StartsWith,
                         {"c:\\program files (x86)\\microsoft\\edgeupdate\\"}));
        r.when.push_back(std::move(g));
        suppress.push_back(std::move(r));
    }
}

// ── TierClassifier ─────────────────────────────────────────────────────────

void TierClassifier::SetBlock(std::shared_ptr<const CollectionBlock> block) {
    if (!block) {
        auto def = std::make_shared<CollectionBlock>();
        def->LoadDefaults();
        block = std::move(def);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    block_ = std::move(block);
}

std::shared_ptr<const CollectionBlock> TierClassifier::Block() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return block_;
}

Tier TierClassifier::Classify(const Event& ev, const LocalMatchSummary& summary) {
    auto block = Block();
    if (!block) {
        // SetBlock 이 아직 안 불렸다 → 기본값으로 채우고 재시도(1회성 경로).
        SetBlock(nullptr);
        block = Block();
    }

    const std::string type = RuleMatcher::ToLowerAscii(ev.common.event_type);
    Tier tier;
    bool bySuppress = false;

    if (summary.alert) {
        // 1) 로컬 탐지(tag/kill)는 무조건 T0. 억제보다 우선.
        tier = Tier::Alert;
    } else {
        // 2) 억제 룰.
        bool suppressed = false;
        for (const LocalRule& rule : block->suppress) {
            if (!rule.eventType.empty() && rule.eventType != type) continue;
            if (RuleMatcher::MatchRule(rule, ev)) { suppressed = true; break; }
        }
        if (suppressed) {
            tier = Tier::Drop;
            bySuppress = true;
        } else if (summary.collect) {
            // 3) collect 룰 승격: 최소 T1 보장(기본 등급이 더 높으면 그대로).
            auto it = block->tierByType.find(type);
            Tier base = (it != block->tierByType.end()) ? it->second : block->fallbackTier;
            tier = (base < Tier::Core) ? base : Tier::Core;
        } else {
            // 4) 등급표.
            auto it = block->tierByType.find(type);
            tier = (it != block->tierByType.end()) ? it->second : block->fallbackTier;
        }
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        stats_.byTier[static_cast<int>(tier)]++;
        if (tier == Tier::Drop) {
            stats_.droppedByType[type]++;
            if (bySuppress) stats_.suppressed++;
        }
    }
    return tier;
}

void TierClassifier::CountOverrideDrop(const std::string& eventTypeLower) {
    std::lock_guard<std::mutex> lock(mutex_);
    stats_.byTier[static_cast<int>(Tier::Drop)]++;
    stats_.droppedByType[eventTypeLower]++;
}

TierStats TierClassifier::Snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return stats_;
}

}  // namespace pawprint
