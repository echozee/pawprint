// contract.cpp
// contract.h 의 직렬화/역직렬화 구현.
#include "contract.h"
#include "json_writer.h"
#include "json_parser.h"

namespace pawprint {

// ── 내부 헬퍼: EventCommon 직렬화 ──────────────────────────────────────────

namespace {

void WriteCommon(JsonWriter& w, const EventCommon& c) {
    w.BeginObject();
    w.Key("event_id").String(c.event_id);
    w.Key("event_type").String(c.event_type);
    w.Key("action").String(c.action);
    w.Key("timestamp_utc").Int(c.timestamp_utc);
    w.Key("host_id").String(c.host_id);
    w.Key("hostname").String(c.hostname);
    w.Key("sensor_version").String(c.sensor_version);
    w.Key("process_guid").String(c.process_guid);
    w.Key("pid").UInt(c.pid);
    w.Key("ppid").UInt(c.ppid);
    w.Key("parent_process_guid").String(c.parent_process_guid);
    w.Key("image_path").String(c.image_path);
    w.Key("command_line").String(c.command_line);
    w.Key("parent_image_path").String(c.parent_image_path);
    w.Key("user").String(c.user);
    w.Key("user_sid").String(c.user_sid);
    w.Key("integrity_level").String(c.integrity_level);
    w.Key("session_id").UInt(c.session_id);
    w.Key("signature_status").String(c.signature_status);
    w.Key("sha256").String(c.sha256);
    if (!c.tier.empty()) {
        w.Key("tier").String(c.tier);  // 수집 등급(없으면 생략: 과거 센서 호환)
    }
    w.EndObject();
}

void WriteField(JsonWriter& w, const FieldEntry& f) {
    w.Key(f.key);
    switch (f.kind) {
        case FieldKind::String: w.String(f.strValue); break;
        case FieldKind::Int:    w.Int(f.intValue); break;
        case FieldKind::UInt:   w.UInt(f.uintValue); break;
        case FieldKind::Bool:   w.Bool(f.boolValue); break;
    }
}

}  // namespace

void Event::WriteTo(JsonWriter& w) const {
    w.BeginObject();
    w.Key("common");
    WriteCommon(w, common);
    w.Key("fields").BeginObject();
    for (const auto& f : fields) {
        WriteField(w, f);
    }
    w.EndObject();
    w.EndObject();
}

std::string SerializeEventBatch(const std::vector<Event>& events, uint32_t dropped) {
    JsonWriter w;
    w.BeginObject();
    w.Key("events").BeginArray();
    for (const auto& e : events) {
        e.WriteTo(w);
    }
    w.EndArray();
    w.Key("dropped").UInt(dropped);
    w.EndObject();
    return w.str();
}

// ── EnrollRequest / EnrollReply ────────────────────────────────────────────

std::string EnrollRequest::ToJson() const {
    JsonWriter w;
    w.BeginObject();
    w.Key("enroll_token").String(enroll_token);
    w.Key("hostname").String(hostname);
    w.Key("os").String(os);
    w.Key("ip").String(ip);
    w.Key("sensor_version").String(sensor_version);
    w.EndObject();
    return w.str();
}

bool EnrollReply::FromJson(const std::string& body) {
    JsonParseResult r = ParseJson(body);
    if (!r.ok || !r.root || r.root->type != JsonType::Object) {
        return false;  // 에러 처리: 파싱 실패/형식 불일치
    }
    host_id = r.root->GetString("host_id");
    agent_token = r.root->GetString("agent_token");
    server_key_id = r.root->GetString("server_key_id");
    // host_id, agent_token 은 필수.
    return !host_id.empty() && !agent_token.empty();
}

// ── Heartbeat ──────────────────────────────────────────────────────────────

std::string Heartbeat::ToJson() const {
    JsonWriter w;
    w.BeginObject();
    w.Key("host_id").String(host_id);
    w.Key("sensor_version").String(sensor_version);
    w.Key("driver_ok").Bool(driver_ok);
    w.Key("queue_len").UInt(queue_len);
    w.Key("dropped").UInt(dropped);
    w.Key("isolated").Bool(isolated);
    // 수집 등급 통계(누계). 서버가 모르는 필드는 무시하므로 하위 호환 안전.
    w.Key("tier_alert").UInt(tier_alert);
    w.Key("tier_core").UInt(tier_core);
    w.Key("tier_context").UInt(tier_context);
    w.Key("tier_dropped").UInt(tier_dropped);
    if (!dropped_by_type.empty()) {
        w.Key("dropped_by_type").BeginObject();
        for (const auto& kv : dropped_by_type) {
            w.Key(kv.first).UInt(kv.second);
        }
        w.EndObject();
    }
    w.EndObject();
    return w.str();
}

// ── Command / CommandResult ────────────────────────────────────────────────

std::string Command::Arg(const std::string& key, const std::string& fallback) const {
    for (const auto& kv : args) {
        if (kv.first == key) return kv.second;
    }
    return fallback;
}

bool ParseCommandList(const std::string& body, std::vector<Command>& outCommands) {
    outCommands.clear();
    JsonParseResult r = ParseJson(body);
    if (!r.ok || !r.root || r.root->type != JsonType::Object) {
        return false;
    }
    auto cmds = r.root->Find("commands");
    if (!cmds || cmds->type != JsonType::Array) {
        return true;  // commands 가 없으면 빈 목록(정상)
    }
    for (const auto& item : cmds->arrayValue) {
        if (!item || item->type != JsonType::Object) continue;
        Command c;
        c.command_id = item->GetString("command_id");
        c.type = item->GetString("type");
        c.server_signature = item->GetString("server_signature");
        c.issued_by = item->GetString("issued_by");
        c.issued_at = item->GetString("issued_at");
        c.threat_id = item->GetString("threat_id");
        c.host_id = item->GetString("host_id");
        c.state = item->GetString("state");
        // args 는 문자열 맵.
        auto args = item->Find("args");
        if (args && args->type == JsonType::Object) {
            for (const auto& kv : args->objectValue) {
                if (kv.second) {
                    c.args.emplace_back(kv.first, kv.second->AsString());
                }
            }
        }
        if (!c.command_id.empty()) {
            outCommands.push_back(std::move(c));
        }
    }
    return true;
}

std::string CommandResult::ToJson() const {
    JsonWriter w;
    w.BeginObject();
    w.Key("command_id").String(command_id);
    w.Key("state").String(state);
    w.Key("message").String(message);
    w.Key("completed_at").Int(completed_at);
    if (!host_id.empty()) w.Key("host_id").String(host_id);
    if (!process_guid.empty()) w.Key("process_guid").String(process_guid);
    if (!rule_id.empty()) w.Key("rule_id").String(rule_id);
    w.EndObject();
    return w.str();
}

}  // namespace pawprint
