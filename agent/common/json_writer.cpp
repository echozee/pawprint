// json_writer.cpp
// json_writer.h 구현. 최소·안전·의존성 없음.
#include "json_writer.h"

#include <cstdio>

namespace pawprint {

JsonWriter::JsonWriter() : needComma_(false), afterKey_(false) {
    buffer_.reserve(4096);  // 이벤트 배치에 적당한 초기 용량
}

void JsonWriter::Clear() {
    buffer_.clear();
    needComma_ = false;
    afterKey_ = false;
}

void JsonWriter::PrependSeparatorIfNeeded() {
    // 방금 키를 썼으면 값 앞에 콤마를 넣지 않는다.
    if (afterKey_) {
        afterKey_ = false;
        return;
    }
    if (needComma_) {
        buffer_.push_back(',');
    }
    needComma_ = true;
}

void JsonWriter::AppendEscaped(const char* data, size_t len) {
    if (data == nullptr) {
        buffer_.append("\"\"");  // 에러 처리: null 은 빈 문자열로
        return;
    }
    buffer_.push_back('"');
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(data[i]);
        switch (c) {
            case '"':  buffer_.append("\\\""); break;
            case '\\': buffer_.append("\\\\"); break;
            case '\b': buffer_.append("\\b"); break;
            case '\f': buffer_.append("\\f"); break;
            case '\n': buffer_.append("\\n"); break;
            case '\r': buffer_.append("\\r"); break;
            case '\t': buffer_.append("\\t"); break;
            default:
                if (c < 0x20) {
                    // 제어 문자는 \u00XX 로 이스케이프.
                    char esc[8];
                    _snprintf_s(esc, sizeof(esc), _TRUNCATE, "\\u%04x", c);
                    buffer_.append(esc);
                } else {
                    // UTF-8 바이트는 그대로 통과(이미 유효 UTF-8 이라고 가정).
                    buffer_.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    buffer_.push_back('"');
}

JsonWriter& JsonWriter::BeginObject() {
    PrependSeparatorIfNeeded();
    buffer_.push_back('{');
    needComma_ = false;
    afterKey_ = false;
    return *this;
}

JsonWriter& JsonWriter::EndObject() {
    buffer_.push_back('}');
    needComma_ = true;
    afterKey_ = false;
    return *this;
}

JsonWriter& JsonWriter::BeginArray() {
    PrependSeparatorIfNeeded();
    buffer_.push_back('[');
    needComma_ = false;
    afterKey_ = false;
    return *this;
}

JsonWriter& JsonWriter::EndArray() {
    buffer_.push_back(']');
    needComma_ = true;
    afterKey_ = false;
    return *this;
}

JsonWriter& JsonWriter::Key(const char* key) {
    PrependSeparatorIfNeeded();
    AppendEscaped(key, key ? std::char_traits<char>::length(key) : 0);
    buffer_.push_back(':');
    afterKey_ = true;   // 다음 값은 콤마 없이
    return *this;
}

JsonWriter& JsonWriter::Key(const std::string& key) {
    PrependSeparatorIfNeeded();
    AppendEscaped(key.data(), key.size());
    buffer_.push_back(':');
    afterKey_ = true;
    return *this;
}

JsonWriter& JsonWriter::String(const char* value) {
    PrependSeparatorIfNeeded();
    AppendEscaped(value, value ? std::char_traits<char>::length(value) : 0);
    return *this;
}

JsonWriter& JsonWriter::String(const std::string& value) {
    PrependSeparatorIfNeeded();
    AppendEscaped(value.data(), value.size());
    return *this;
}

JsonWriter& JsonWriter::Int(int64_t value) {
    PrependSeparatorIfNeeded();
    char tmp[32];
    _snprintf_s(tmp, sizeof(tmp), _TRUNCATE, "%lld", static_cast<long long>(value));
    buffer_.append(tmp);
    return *this;
}

JsonWriter& JsonWriter::UInt(uint64_t value) {
    PrependSeparatorIfNeeded();
    char tmp[32];
    _snprintf_s(tmp, sizeof(tmp), _TRUNCATE, "%llu", static_cast<unsigned long long>(value));
    buffer_.append(tmp);
    return *this;
}

JsonWriter& JsonWriter::Bool(bool value) {
    PrependSeparatorIfNeeded();
    buffer_.append(value ? "true" : "false");
    return *this;
}

JsonWriter& JsonWriter::Null() {
    PrependSeparatorIfNeeded();
    buffer_.append("null");
    return *this;
}

JsonWriter& JsonWriter::Raw(const std::string& rawJson) {
    PrependSeparatorIfNeeded();
    buffer_.append(rawJson);
    return *this;
}

}  // namespace pawprint
