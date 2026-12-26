// contract.h
// 서버와 주고받는 HTTP+JSON 계약(M1 부트스트랩 트랜스포트)의 C++ 구조체 정의.
// 필드명은 서버가 노출하는 snake_case 계약과 1:1 로 대응한다(권위 있는 명세).
// 직렬화는 json_writer, 역직렬화는 json_parser 를 사용한다. C++17.
#pragma once

#include <string>
#include <vector>
#include <cstdint>
#include <memory>
#include <utility>

namespace pawprint {

class JsonWriter;
class JsonValue;

// ── 공통 열거형(LOG_SCHEMA §5 미러링, 문자열 계약 값) ───────────────────────

// event_type 문자열 값(계약 C 와 일치).
// process_create, process_terminate, thread_create, image_load, file_event,
// registry_event, network_connect, dns_query, process_access, named_pipe,
// wmi_activity, script_block, auth_logon, service_install, scheduled_task

// signature_status: unchecked/valid/expired/revoked/unsigned/distrusted/error
// integrity_level:  Untrusted/Low/Medium/High/System

// ── 타입별 필드를 담는 경량 값 ─────────────────────────────────────────────

enum class FieldKind { String, Int, UInt, Bool };

// Event.fields 의 한 항목. 순서를 보존하기 위해 vector 로 묶는다.
struct FieldEntry {
    std::string key;
    FieldKind kind = FieldKind::String;
    std::string strValue;   // kind==String
    int64_t intValue = 0;   // kind==Int
    uint64_t uintValue = 0; // kind==UInt
    bool boolValue = false; // kind==Bool

    static FieldEntry Str(std::string k, std::string v) {
        FieldEntry e; e.key = std::move(k); e.kind = FieldKind::String; e.strValue = std::move(v); return e;
    }
    static FieldEntry I64(std::string k, int64_t v) {
        FieldEntry e; e.key = std::move(k); e.kind = FieldKind::Int; e.intValue = v; return e;
    }
    static FieldEntry U64(std::string k, uint64_t v) {
        FieldEntry e; e.key = std::move(k); e.kind = FieldKind::UInt; e.uintValue = v; return e;
    }
    static FieldEntry Boolean(std::string k, bool v) {
        FieldEntry e; e.key = std::move(k); e.kind = FieldKind::Bool; e.boolValue = v; return e;
    }
};

// ── EventCommon (계약 C 의 공통 필드) ──────────────────────────────────────

struct EventCommon {
    std::string event_id;            // 레코드 고유 ID(UUID)
    std::string event_type;          // process_create 등
    std::string action;              // 구체 행위
    int64_t timestamp_utc = 0;       // ns 단위 int64
    std::string host_id;
    std::string hostname;
    std::string sensor_version;
    std::string process_guid;
    uint32_t pid = 0;
    uint32_t ppid = 0;
    std::string parent_process_guid;
    std::string image_path;
    std::string command_line;
    std::string parent_image_path;
    std::string user;
    std::string user_sid;
    std::string integrity_level;
    uint32_t session_id = 0;
    std::string signature_status;
    std::string sha256;
    std::string tier;                // 수집 등급(alert/core/context). 비면 미분류(과거 센서)
};

// ── Event = {common, fields} ───────────────────────────────────────────────

struct Event {
    EventCommon common;
    std::vector<FieldEntry> fields;  // 타입별 상세 필드(순서 보존)

    // this 이벤트를 writer 에 {"common":{...},"fields":{...}} 형태로 직렬화한다.
    void WriteTo(JsonWriter& writer) const;
};

// ── /v1/enroll ─────────────────────────────────────────────────────────────

struct EnrollRequest {
    std::string enroll_token;
    std::string hostname;
    std::string os;
    std::string ip;
    std::string sensor_version;

    std::string ToJson() const;
};

struct EnrollReply {
    std::string host_id;
    std::string agent_token;
    std::string server_key_id;

    // 서버 응답 JSON 에서 파싱. 성공 여부 반환.
    bool FromJson(const std::string& body);
};

// ── /v1/heartbeat ──────────────────────────────────────────────────────────

struct Heartbeat {
    std::string host_id;
    std::string sensor_version;
    bool driver_ok = false;
    uint32_t queue_len = 0;
    uint32_t dropped = 0;
    bool isolated = false;

    // 수집 등급 통계(센서 기동 후 누계). docs/COLLECTION_TIERS.md §5.
    uint64_t tier_alert = 0;    // T0 건수
    uint64_t tier_core = 0;     // T1 건수
    uint64_t tier_context = 0;  // T2 건수
    uint64_t tier_dropped = 0;  // T3(억제·오버라이드 포함) 건수
    // 타입별 T3 드롭 건수(순서 보존). 비면 직렬화 생략.
    std::vector<std::pair<std::string, uint64_t>> dropped_by_type;

    std::string ToJson() const;
};

// ── /v1/events ─────────────────────────────────────────────────────────────

// {"events":[...],"dropped":N} 본문을 직렬화한다.
std::string SerializeEventBatch(const std::vector<Event>& events, uint32_t dropped);

// ── 명령(/v1/commands, /v1/results) ────────────────────────────────────────

// Command.type 값: KILL_PROCESS/COLLECT_FILE/DELETE_FILE/BLOCK_NETWORK/
//                  ISOLATE_HOST/UNISOLATE_HOST
struct Command {
    std::string command_id;
    std::string type;
    std::vector<std::pair<std::string, std::string>> args;  // 문자열 맵(순서 보존)
    std::string server_signature;  // base64 ed25519 서명
    std::string issued_by;
    std::string issued_at;
    std::string threat_id;
    std::string host_id;
    std::string state;

    // args 에서 키를 조회. 없으면 fallback.
    std::string Arg(const std::string& key, const std::string& fallback = std::string()) const;
};

// GET /v1/commands 응답 파싱 → Command 목록.
bool ParseCommandList(const std::string& body, std::vector<Command>& outCommands);

// CommandResult.state: ACKED/RUNNING/DONE/FAILED
struct CommandResult {
    std::string command_id;
    std::string state;
    std::string message;
    int64_t completed_at = 0;  // ns

    // 로컬 자동 대응 보고(command_id "LOCAL-…")에서만 채운다. 서버가 명령 레코드를
    // 새로 만들 때 필요한 식별 정보이며, 서버 발행 명령의 회신에서는 비워 둔다.
    std::string host_id;
    std::string process_guid;
    std::string rule_id;

    std::string ToJson() const;
};

}  // namespace pawprint
