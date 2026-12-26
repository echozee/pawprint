// localrules/bundle.cpp
// bundle.h 구현. 공용 JSON 파서(common/json_parser) 위에서 스키마를 검증한다.
#include "bundle.h"

#include <set>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "../../common/json_parser.h"
#include "../../common/raii.h"

namespace pawprint {

namespace {

constexpr DWORD MAX_BUNDLE_BYTES = 4u * 1024u * 1024u;  // 번들 파일 상한

bool ParseOp(const std::string& s, MatchOp& out) {
    const std::string v = RuleMatcher::ToLowerAscii(s);
    if (v == "equals" || v.empty()) { out = MatchOp::Equals; return true; }
    if (v == "contains")            { out = MatchOp::Contains; return true; }
    if (v == "startswith")          { out = MatchOp::StartsWith; return true; }
    if (v == "endswith")            { out = MatchOp::EndsWith; return true; }
    return false;
}

// value: 문자열 또는 문자열 배열 → 소문자 목록. 비어 있으면 false.
bool ParseValues(const JsonValue& v, std::vector<std::string>& out) {
    out.clear();
    if (v.type == JsonType::String) {
        if (v.stringValue.empty()) return false;
        out.push_back(RuleMatcher::ToLowerAscii(v.stringValue));
        return true;
    }
    if (v.type == JsonType::Number) {
        // 숫자는 정수 문자열로(예: logon_type: 10).
        out.push_back(std::to_string(static_cast<long long>(v.numberValue)));
        return true;
    }
    if (v.type == JsonType::Array) {
        for (const auto& item : v.arrayValue) {
            if (!item) return false;
            if (item->type == JsonType::String) {
                if (item->stringValue.empty()) return false;
                out.push_back(RuleMatcher::ToLowerAscii(item->stringValue));
            } else if (item->type == JsonType::Number) {
                out.push_back(std::to_string(static_cast<long long>(item->numberValue)));
            } else {
                return false;
            }
        }
        return !out.empty();
    }
    return false;
}

// 조건 객체 하나 파싱. 실패 사유는 err 에.
bool ParseCondition(const JsonValue& v, RuleCondition& out, std::string& err) {
    if (v.type != JsonType::Object) { err = "condition is not an object"; return false; }
    out.field = RuleMatcher::ToLowerAscii(v.GetString("field"));
    if (out.field.empty()) { err = "condition.field missing"; return false; }
    if (!ParseOp(v.GetString("op"), out.op)) { err = "unknown op '" + v.GetString("op") + "'"; return false; }
    auto val = v.Find("value");
    if (!val || !ParseValues(*val, out.values)) { err = "condition.value missing/empty for " + out.field; return false; }
    const std::string match = RuleMatcher::ToLowerAscii(v.GetString("match", "any"));
    if (match == "all") out.matchAll = true;
    else if (match == "any") out.matchAll = false;
    else { err = "match must be any|all"; return false; }
    return true;
}

// 묶음 배열(배열의 배열) 파싱. 빈 묶음은 오류.
bool ParseGroups(const JsonValue& v, std::vector<ConditionGroup>& out, std::string& err) {
    out.clear();
    if (v.type != JsonType::Array) { err = "groups is not an array"; return false; }
    for (const auto& g : v.arrayValue) {
        if (!g || g->type != JsonType::Array) { err = "group is not an array"; return false; }
        ConditionGroup group;
        for (const auto& c : g->arrayValue) {
            if (!c) { err = "null condition"; return false; }
            RuleCondition cond;
            if (!ParseCondition(*c, cond, err)) return false;
            group.push_back(std::move(cond));
        }
        if (group.empty()) { err = "empty group"; return false; }
        out.push_back(std::move(group));
    }
    return true;
}

bool ParseLocalAction(const JsonValue* v, LocalAction& out, std::string& err) {
    out = LocalAction{};
    if (!v) return true;  // local 블록 없음 → tag 기본
    if (v->type != JsonType::Object) { err = "local is not an object"; return false; }
    const std::string mode = RuleMatcher::ToLowerAscii(v->GetString("mode", "tag"));
    if (mode == "tag") out.mode = LocalMode::Tag;
    else if (mode == "kill") out.mode = LocalMode::Kill;
    else if (mode == "collect") out.mode = LocalMode::Collect;  // 수집 승격 전용(탐지 아님)
    else { err = "local.mode must be tag|kill|collect"; return false; }
    const std::string target = RuleMatcher::ToLowerAscii(v->GetString("target", "self"));
    if (target == "self") out.target = KillTarget::Self;
    else if (target == "parent") out.target = KillTarget::Parent;
    else if (target == "self_and_parent") out.target = KillTarget::SelfAndParent;
    else { err = "local.target must be self|parent|self_and_parent"; return false; }
    if (auto s = v->Find("skip_signed_parent")) out.skipSignedParent = s->AsBool(true);
    if (auto n = v->Find("notify")) out.notify = n->AsBool(false);
    return true;
}

bool ParseRule(const JsonValue& v, LocalRule& out, std::string& err) {
    if (v.type != JsonType::Object) { err = "rule is not an object"; return false; }
    out.id = v.GetString("id");
    if (out.id.empty()) { err = "id missing"; return false; }
    out.name = v.GetString("name", out.id);
    out.level = RuleMatcher::ToLowerAscii(v.GetString("level", "medium"));
    out.technique = v.GetString("technique");
    out.eventType = RuleMatcher::ToLowerAscii(v.GetString("event_type"));
    if (out.eventType.empty()) { err = "event_type missing"; return false; }
    if (auto c = v.Find("confidence")) out.confidence = static_cast<int>(c->AsInt(50));
    if (out.confidence < 0 || out.confidence > 100) { err = "confidence out of range"; return false; }

    auto when = v.Find("when");
    if (!when || !ParseGroups(*when, out.when, err)) {
        if (err.empty()) err = "when missing";
        return false;
    }
    if (out.when.empty()) { err = "when has no groups"; return false; }
    if (auto unless = v.Find("unless")) {
        if (!ParseGroups(*unless, out.unless, err)) return false;
    }
    if (!ParseLocalAction(v.Find("local").get(), out.local, err)) return false;
    return true;
}

void ParsePolicy(const JsonValue* v, LocalPolicy& out) {
    out = LocalPolicy{};
    if (!v || v->type != JsonType::Object) return;
    if (auto e = v->Find("enforce")) out.enforce = e->AsBool(false);
    if (auto m = v->Find("max_actions_per_hour")) {
        int64_t n = m->AsInt(5);
        out.maxActionsPerHour = (n < 0) ? 0u : static_cast<uint32_t>(n);
    }
    if (auto n = v->Find("notify")) out.notify = n->AsBool(true);
    if (auto p = v->Find("protected_images")) {
        if (p->type == JsonType::Array) {
            for (const auto& item : p->arrayValue) {
                if (item && item->type == JsonType::String && !item->stringValue.empty()) {
                    out.protectedImages.push_back(RuleMatcher::ToLowerAscii(item->stringValue));
                }
            }
        }
    }
}

// 등급 이름 → Tier. 실패 시 false.
bool ParseTierName(const std::string& s, Tier& out) {
    const std::string v = RuleMatcher::ToLowerAscii(s);
    if (v == "alert")   { out = Tier::Alert; return true; }
    if (v == "core")    { out = Tier::Core; return true; }
    if (v == "context") { out = Tier::Context; return true; }
    if (v == "drop")    { out = Tier::Drop; return true; }
    return false;
}

// collection.suppress 의 룰 하나 파싱. ParseRule 과 달리 event_type 이 선택이며
// 생략·"*" 이면 모든 타입에 적용된다. local 블록은 무시한다.
bool ParseSuppressRule(const JsonValue& v, LocalRule& out, std::string& err) {
    if (v.type != JsonType::Object) { err = "suppress rule is not an object"; return false; }
    out.id = v.GetString("id");
    if (out.id.empty()) { err = "suppress id missing"; return false; }
    out.name = v.GetString("name", out.id);
    out.eventType = RuleMatcher::ToLowerAscii(v.GetString("event_type"));
    if (out.eventType == "*") out.eventType.clear();
    auto when = v.Find("when");
    if (!when || !ParseGroups(*when, out.when, err)) {
        if (err.empty()) err = "when missing";
        return false;
    }
    if (out.when.empty()) { err = "when has no groups"; return false; }
    if (auto unless = v.Find("unless")) {
        if (!ParseGroups(*unless, out.unless, err)) return false;
    }
    return true;
}

// 번들의 collection 블록. 블록이 없으면 기본값 유지, 있으면 지정된 항목만 덮어쓴다.
// 깨진 항목은 경고로 남기고 기본값/이전 값을 유지한다(번들 전체를 실패시키지 않는다).
void ParseCollection(const JsonValue* v, CollectionBlock& out, std::vector<std::string>& warnings) {
    if (!v) return;
    if (v->type != JsonType::Object) {
        warnings.push_back("collection: not an object, using defaults");
        return;
    }

    // tiers: { "core": [타입...], "context": [타입...], "fallback": "drop" }
    if (auto tiers = v->Find("tiers")) {
        if (tiers->type == JsonType::Object) {
            std::map<std::string, Tier> table;
            bool ok = true;
            for (const auto& kv : tiers->objectValue) {
                if (kv.first == "fallback") continue;
                Tier t;
                if (!ParseTierName(kv.first, t) || t == Tier::Alert) {
                    warnings.push_back("collection.tiers: unknown tier '" + kv.first + "'");
                    ok = false;
                    continue;
                }
                if (!kv.second || kv.second->type != JsonType::Array) {
                    warnings.push_back("collection.tiers." + kv.first + ": not an array");
                    ok = false;
                    continue;
                }
                for (const auto& item : kv.second->arrayValue) {
                    if (item && item->type == JsonType::String && !item->stringValue.empty()) {
                        table[RuleMatcher::ToLowerAscii(item->stringValue)] = t;
                    }
                }
            }
            if (ok && !table.empty()) out.tierByType = std::move(table);
            Tier fb;
            if (ParseTierName(tiers->GetString("fallback", "drop"), fb)) out.fallbackTier = fb;
        } else {
            warnings.push_back("collection.tiers: not an object");
        }
    }

    // context_window: { before_sec, after_sec }
    if (auto w = v->Find("context_window")) {
        if (w->type == JsonType::Object) {
            int64_t b = out.contextBeforeSec, a = out.contextAfterSec;
            if (auto n = w->Find("before_sec")) b = n->AsInt(b);
            if (auto n = w->Find("after_sec")) a = n->AsInt(a);
            if (b >= 0 && b <= 3600) out.contextBeforeSec = static_cast<uint32_t>(b);
            if (a >= 0 && a <= 3600) out.contextAfterSec = static_cast<uint32_t>(a);
        }
    }

    // upload: { mode: alert_only|core|full, interval_ms }
    if (auto u = v->Find("upload")) {
        if (u->type == JsonType::Object) {
            const std::string mode = RuleMatcher::ToLowerAscii(u->GetString("mode"));
            if (mode == "alert_only") out.uploadMode = UploadMode::AlertOnly;
            else if (mode == "core") out.uploadMode = UploadMode::Core;
            else if (mode == "full") out.uploadMode = UploadMode::Full;
            else if (!mode.empty()) warnings.push_back("collection.upload.mode: unknown '" + mode + "'");
            int64_t ms = out.uploadIntervalMs;
            if (auto n = u->Find("interval_ms")) ms = n->AsInt(ms);
            if (ms >= 1000 && ms <= 600000) out.uploadIntervalMs = static_cast<uint32_t>(ms);
        }
    }

    // retention: { hours, context_hours, db_max_mb }
    if (auto r = v->Find("retention")) {
        if (r->type == JsonType::Object) {
            int64_t h = out.retentionHours;
            if (auto n = r->Find("hours")) h = n->AsInt(h);
            if (h >= 1 && h <= 24 * 30) out.retentionHours = static_cast<uint32_t>(h);
            int64_t ch = out.contextRetentionHours;
            if (auto n = r->Find("context_hours")) ch = n->AsInt(ch);
            if (ch >= 1 && ch <= 24 * 30) out.contextRetentionHours = static_cast<uint32_t>(ch);
            int64_t mb = static_cast<int64_t>(out.dbMaxBytes / (1024 * 1024));
            if (auto n = r->Find("db_max_mb")) mb = n->AsInt(mb);
            if (mb >= 16 && mb <= 64 * 1024) out.dbMaxBytes = static_cast<uint64_t>(mb) * 1024 * 1024;
        }
    }

    // suppress: 지정되면 내장 기본값을 통째로 대체(번들이 전체 목록의 권위).
    if (auto s = v->Find("suppress")) {
        if (s->type == JsonType::Array) {
            std::vector<LocalRule> list;
            for (size_t i = 0; i < s->arrayValue.size(); ++i) {
                const auto& rv = s->arrayValue[i];
                LocalRule rule;
                std::string err;
                if (!rv || !ParseSuppressRule(*rv, rule, err)) {
                    warnings.push_back("collection.suppress[" + std::to_string(i) + "] skipped: " + err);
                    continue;
                }
                list.push_back(std::move(rule));
            }
            out.suppress = std::move(list);
        } else {
            warnings.push_back("collection.suppress: not an array");
        }
    }
}

}  // namespace

BundleLoadResult ParseLocalBundle(const std::string& jsonText, LocalBundle& out) {
    BundleLoadResult res;
    JsonParseResult parsed = ParseJson(jsonText);
    if (!parsed.ok || !parsed.root) {
        res.error = "json parse failed: " + parsed.error;
        return res;
    }
    const JsonValue& root = *parsed.root;
    if (root.type != JsonType::Object) {
        res.error = "bundle root is not an object";
        return res;
    }
    auto rules = root.Find("rules");
    if (!rules || rules->type != JsonType::Array) {
        res.error = "bundle.rules missing or not an array";
        return res;
    }

    LocalBundle bundle;
    bundle.version = root.GetString("bundle_version");
    bundle.issuedAt = root.GetString("issued_at");
    ParsePolicy(root.Find("policy").get(), bundle.policy);
    // 수집 등급제: 내장 기본값 위에 번들 collection 블록을 덮어쓴다.
    bundle.collection.LoadDefaults();
    ParseCollection(root.Find("collection").get(), bundle.collection, res.warnings);

    std::set<std::string> seen;
    for (size_t i = 0; i < rules->arrayValue.size(); ++i) {
        const auto& rv = rules->arrayValue[i];
        LocalRule rule;
        std::string err;
        if (!rv || !ParseRule(*rv, rule, err)) {
            res.warnings.push_back("rule[" + std::to_string(i) + "] skipped: " + err);
            res.skipped++;
            continue;
        }
        if (!seen.insert(rule.id).second) {
            res.warnings.push_back("rule " + rule.id + " skipped: duplicate id");
            res.skipped++;
            continue;
        }
        bundle.rules.push_back(std::move(rule));
    }
    bundle.BuildIndex();
    res.loaded = bundle.rules.size();
    res.ok = true;
    out = std::move(bundle);
    return res;
}

BundleLoadResult LoadLocalBundleFromFile(const std::wstring& path, LocalBundle& out) {
    BundleLoadResult res;
    UniqueFileHandle f(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!f.valid()) {
        res.error = "open failed (err=" + std::to_string(GetLastError()) + ")";
        return res;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(f.get(), &size) || size.QuadPart < 0) {
        res.error = "size query failed";
        return res;
    }
    if (size.QuadPart > MAX_BUNDLE_BYTES) {
        res.error = "bundle too large (" + std::to_string(size.QuadPart) + " bytes)";
        return res;
    }
    std::string text(static_cast<size_t>(size.QuadPart), '\0');
    DWORD total = 0;
    while (total < text.size()) {
        DWORD got = 0;
        DWORD want = static_cast<DWORD>(text.size() - total);
        if (!ReadFile(f.get(), &text[total], want, &got, nullptr)) {
            res.error = "read failed (err=" + std::to_string(GetLastError()) + ")";
            return res;
        }
        if (got == 0) break;
        total += got;
    }
    text.resize(total);
    // UTF-8 BOM 제거.
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB && static_cast<unsigned char>(text[2]) == 0xBF) {
        text.erase(0, 3);
    }
    return ParseLocalBundle(text, out);
}

}  // namespace pawprint
