// json_writer.h
// 외부 의존성 없는 최소 JSON 직렬화기. 이벤트 업로드 핫패스에서 사용.
// 설계: 문자열 버퍼에 토큰을 순차적으로 append 한다. 중첩은 호출자가 Begin/End 로 관리.
// 모든 문자열 값은 RFC 8259 규칙으로 escape 한다. C++17.
#pragma once

#include <string>
#include <cstdint>

namespace pawprint {

// 스트리밍 방식 JSON 작성기.
// 사용 예:
//   JsonWriter w;
//   w.BeginObject();
//   w.Key("ok").Bool(true);
//   w.Key("events").BeginArray();
//   ... w.EndArray();
//   w.EndObject();
//   const std::string& s = w.str();
class JsonWriter {
public:
    JsonWriter();

    // 컨테이너.
    JsonWriter& BeginObject();
    JsonWriter& EndObject();
    JsonWriter& BeginArray();
    JsonWriter& EndArray();

    // 객체 키. 다음 Value 호출과 짝을 이룬다.
    JsonWriter& Key(const char* key);
    JsonWriter& Key(const std::string& key);

    // 값들. UTF-8 문자열 입력 가정.
    JsonWriter& String(const char* value);
    JsonWriter& String(const std::string& value);
    JsonWriter& Int(int64_t value);
    JsonWriter& UInt(uint64_t value);
    JsonWriter& Bool(bool value);
    JsonWriter& Null();

    // 원시(raw) JSON 토큰을 그대로 삽입(이미 유효한 JSON 일 때만).
    JsonWriter& Raw(const std::string& rawJson);

    // 완성된 문자열.
    const std::string& str() const { return buffer_; }

    // 재사용을 위한 초기화.
    void Clear();

private:
    // 값/키 앞에 필요한 콤마를 자동 삽입한다.
    void PrependSeparatorIfNeeded();
    void AppendEscaped(const char* data, size_t len);

    std::string buffer_;
    bool needComma_;   // 현재 컨테이너에서 다음 요소 앞에 콤마가 필요한지
    bool afterKey_;    // 방금 키를 썼는지(값 앞 콤마 금지)
};

}  // namespace pawprint
