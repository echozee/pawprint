// json_parser.h
// 외부 의존성 없는 최소 JSON 파서. 서버 응답(enroll/commands) 파싱용.
// 재귀 하향 파서로 JsonValue 트리를 만든다. 핫패스가 아니므로 단순성 우선.
// C++17.
#pragma once

#include <string>
#include <vector>
#include <map>
#include <memory>
#include <cstdint>

namespace pawprint {

enum class JsonType { Null, Bool, Number, String, Array, Object };

// JSON 값 노드. 소유는 shared_ptr 로만(raw owning pointer 금지).
class JsonValue {
public:
    JsonType type = JsonType::Null;

    bool boolValue = false;
    double numberValue = 0.0;       // 숫자는 double 로 보관
    std::string stringValue;
    std::vector<std::shared_ptr<JsonValue>> arrayValue;
    std::map<std::string, std::shared_ptr<JsonValue>> objectValue;

    // 편의 접근자. 타입 불일치 시 기본값을 돌려준다(에러 처리 내장).
    bool IsNull() const { return type == JsonType::Null; }
    std::string AsString(const std::string& fallback = std::string()) const {
        return type == JsonType::String ? stringValue : fallback;
    }
    int64_t AsInt(int64_t fallback = 0) const {
        return type == JsonType::Number ? static_cast<int64_t>(numberValue) : fallback;
    }
    uint64_t AsUInt(uint64_t fallback = 0) const {
        return type == JsonType::Number ? static_cast<uint64_t>(numberValue) : fallback;
    }
    bool AsBool(bool fallback = false) const {
        return type == JsonType::Bool ? boolValue : fallback;
    }

    // 객체에서 키를 찾는다. 없으면 nullptr.
    std::shared_ptr<JsonValue> Find(const std::string& key) const {
        if (type != JsonType::Object) return nullptr;
        auto it = objectValue.find(key);
        return it == objectValue.end() ? nullptr : it->second;
    }

    // 객체 키의 문자열 값을 바로 얻는다.
    std::string GetString(const std::string& key, const std::string& fallback = std::string()) const {
        auto v = Find(key);
        return v ? v->AsString(fallback) : fallback;
    }
};

// 파싱 결과. 성공 시 root 가 채워지고, 실패 시 ok=false + error 메시지.
struct JsonParseResult {
    bool ok = false;
    std::shared_ptr<JsonValue> root;
    std::string error;
};

// 입력 텍스트를 파싱한다. 모든 입력은 길이 기준으로 안전하게 처리.
JsonParseResult ParseJson(const std::string& text);

}  // namespace pawprint
