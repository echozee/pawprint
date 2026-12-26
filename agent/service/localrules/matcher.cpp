// localrules/matcher.cpp
// matcher.h 구현. 핫패스(이벤트당 호출)이므로 할당을 최소화한다:
//  - 룰 값은 로드 시 이미 소문자.
//  - 이벤트 필드는 EventView 가 처음 요청될 때 한 번 소문자화해 캐시한다.
//  - AND 는 첫 거짓에서, OR 는 첫 참에서 멈춘다. unless 는 when 이 맞았을 때만 본다.
#include "matcher.h"

#include <cctype>

namespace pawprint {

namespace {

// 이벤트 필드 읽기 뷰. 필드명 → (존재 여부, 소문자 값) 을 지연 계산한다.
class EventView {
public:
    explicit EventView(const Event& ev) : ev_(ev) {}

    // 필드 값을 돌려준다. present=false 면 이벤트에 그 필드가 없다.
    const std::string& Get(const std::string& field, bool& present) {
        auto it = cache_.find(field);
        if (it != cache_.end()) {
            present = it->second.first;
            return it->second.second;
        }
        std::string raw;
        bool found = Resolve(field, raw);
        auto& slot = cache_[field];
        slot.first = found;
        slot.second = found ? RuleMatcher::ToLowerAscii(raw) : std::string();
        present = found;
        return slot.second;
    }

private:
    // 공통 필드는 이름으로 직접, 그 외는 fields 벡터에서 찾는다.
    bool Resolve(const std::string& field, std::string& out) const {
        const EventCommon& c = ev_.common;
        if (field == "event_type")          { out = c.event_type; return true; }
        if (field == "action")              { out = c.action; return true; }
        if (field == "hostname")            { out = c.hostname; return true; }
        if (field == "image_path")          { out = c.image_path; return true; }
        if (field == "command_line")        { out = c.command_line; return true; }
        if (field == "parent_image_path")   { out = c.parent_image_path; return true; }
        if (field == "user")                { out = c.user; return true; }
        if (field == "user_sid")            { out = c.user_sid; return true; }
        if (field == "integrity_level")     { out = c.integrity_level; return true; }
        if (field == "signature_status")    { out = c.signature_status; return true; }
        if (field == "sha256")              { out = c.sha256; return true; }
        if (field == "process_guid")        { out = c.process_guid; return true; }
        if (field == "parent_process_guid") { out = c.parent_process_guid; return true; }
        if (field == "pid")                 { out = std::to_string(c.pid); return true; }
        if (field == "ppid")                { out = std::to_string(c.ppid); return true; }
        if (field == "session_id")          { out = std::to_string(c.session_id); return true; }

        for (const FieldEntry& f : ev_.fields) {
            if (f.key != field) continue;
            switch (f.kind) {
                case FieldKind::String: out = f.strValue; break;
                case FieldKind::Int:    out = std::to_string(f.intValue); break;
                case FieldKind::UInt:   out = std::to_string(f.uintValue); break;
                case FieldKind::Bool:   out = f.boolValue ? "true" : "false"; break;
            }
            return true;
        }
        return false;
    }

    const Event& ev_;
    std::map<std::string, std::pair<bool, std::string>> cache_;
};

// 단일 값 비교. 양쪽 모두 소문자.
bool TestOne(MatchOp op, const std::string& got, const std::string& want) {
    switch (op) {
        case MatchOp::Equals:
            return got == want;
        case MatchOp::Contains:
            return !want.empty() && got.find(want) != std::string::npos;
        case MatchOp::StartsWith:
            return got.size() >= want.size() && got.compare(0, want.size(), want) == 0;
        case MatchOp::EndsWith:
            return got.size() >= want.size() &&
                   got.compare(got.size() - want.size(), want.size(), want) == 0;
    }
    return false;
}

// 조건 하나 평가. 필드가 없으면 거짓.
bool TestCondition(const RuleCondition& cond, EventView& view) {
    bool present = false;
    const std::string& got = view.Get(cond.field, present);
    if (!present) return false;
    if (cond.matchAll) {
        for (const auto& v : cond.values) {
            if (!TestOne(cond.op, got, v)) return false;
        }
        return true;
    }
    for (const auto& v : cond.values) {
        if (TestOne(cond.op, got, v)) return true;
    }
    return false;
}

// 묶음 = AND. 조건이 없는 묶음은 거짓(실수로 전부 매칭되는 일 방지).
bool TestGroup(const ConditionGroup& group, EventView& view) {
    if (group.empty()) return false;
    for (const auto& cond : group) {
        if (!TestCondition(cond, view)) return false;
    }
    return true;
}

// 묶음 목록 = OR.
bool TestAnyGroup(const std::vector<ConditionGroup>& groups, EventView& view) {
    for (const auto& g : groups) {
        if (TestGroup(g, view)) return true;
    }
    return false;
}

bool MatchWithView(const LocalRule& rule, EventView& view) {
    if (rule.when.empty()) return false;
    if (!TestAnyGroup(rule.when, view)) return false;
    if (!rule.unless.empty() && TestAnyGroup(rule.unless, view)) return false;
    return true;
}

}  // namespace

std::string RuleMatcher::ToLowerAscii(const std::string& s) {
    std::string out(s);
    for (char& ch : out) {
        unsigned char u = static_cast<unsigned char>(ch);
        if (u < 0x80) ch = static_cast<char>(std::tolower(u));
    }
    return out;
}

void LocalBundle::BuildIndex() {
    byEventType.clear();
    for (size_t i = 0; i < rules.size(); ++i) {
        byEventType[rules[i].eventType].push_back(i);
    }
}

bool RuleMatcher::MatchRule(const LocalRule& rule, const Event& ev) {
    if (!rule.eventType.empty() && rule.eventType != ToLowerAscii(ev.common.event_type)) {
        return false;
    }
    EventView view(ev);
    return MatchWithView(rule, view);
}

std::vector<const LocalRule*> RuleMatcher::Evaluate(const LocalBundle& bundle, const Event& ev) {
    std::vector<const LocalRule*> out;
    if (bundle.rules.empty()) return out;

    EventView view(ev);
    const std::string type = ToLowerAscii(ev.common.event_type);

    // 타입별 룰 + 타입 무관("") 룰만 본다.
    const std::string* keys[2] = { &type, nullptr };
    static const std::string ANY;
    keys[1] = &ANY;
    for (const std::string* key : keys) {
        auto it = bundle.byEventType.find(*key);
        if (it == bundle.byEventType.end()) continue;
        for (size_t idx : it->second) {
            if (idx >= bundle.rules.size()) continue;  // 인덱스 범위 방어
            const LocalRule& rule = bundle.rules[idx];
            if (MatchWithView(rule, view)) out.push_back(&rule);
        }
    }
    return out;
}

}  // namespace pawprint
