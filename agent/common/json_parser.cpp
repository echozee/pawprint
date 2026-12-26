// json_parser.cpp
// json_parser.h 구현. 재귀 하향(recursive descent) 파서.
#include "json_parser.h"

#include <cctype>
#include <cstdlib>

namespace pawprint {

namespace {

// 파서 내부 상태. 입력 범위를 벗어나지 않도록 pos 와 size 를 항상 비교한다.
class Parser {
public:
    Parser(const std::string& text) : text_(text), pos_(0) {}

    JsonParseResult Run() {
        JsonParseResult result;
        SkipWhitespace();
        auto value = ParseValue();
        if (!value) {
            result.ok = false;
            result.error = error_.empty() ? "parse failed" : error_;
            return result;
        }
        SkipWhitespace();
        // 끝에 불필요한 토큰이 남으면 느슨하게 허용(서버 응답 호환성).
        result.ok = true;
        result.root = value;
        return result;
    }

private:
    const std::string& text_;
    size_t pos_;
    std::string error_;

    bool Eof() const { return pos_ >= text_.size(); }
    char Peek() const { return Eof() ? '\0' : text_[pos_]; }

    void SkipWhitespace() {
        while (!Eof()) {
            char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    std::shared_ptr<JsonValue> Fail(const char* msg) {
        if (error_.empty()) error_ = msg;
        return nullptr;
    }

    std::shared_ptr<JsonValue> ParseValue() {
        SkipWhitespace();
        if (Eof()) return Fail("unexpected end");
        char c = Peek();
        switch (c) {
            case '{': return ParseObject();
            case '[': return ParseArray();
            case '"': return ParseString();
            case 't':
            case 'f': return ParseBool();
            case 'n': return ParseNull();
            default:
                if (c == '-' || (c >= '0' && c <= '9')) {
                    return ParseNumber();
                }
                return Fail("unexpected token");
        }
    }

    std::shared_ptr<JsonValue> ParseObject() {
        auto node = std::make_shared<JsonValue>();
        node->type = JsonType::Object;
        ++pos_;  // '{'
        SkipWhitespace();
        if (Peek() == '}') { ++pos_; return node; }
        while (true) {
            SkipWhitespace();
            if (Peek() != '"') return Fail("expected key string");
            auto key = ParseString();
            if (!key) return nullptr;
            SkipWhitespace();
            if (Peek() != ':') return Fail("expected colon");
            ++pos_;  // ':'
            auto value = ParseValue();
            if (!value) return nullptr;
            node->objectValue[key->stringValue] = value;
            SkipWhitespace();
            char c = Peek();
            if (c == ',') { ++pos_; continue; }
            if (c == '}') { ++pos_; break; }
            return Fail("expected ',' or '}'");
        }
        return node;
    }

    std::shared_ptr<JsonValue> ParseArray() {
        auto node = std::make_shared<JsonValue>();
        node->type = JsonType::Array;
        ++pos_;  // '['
        SkipWhitespace();
        if (Peek() == ']') { ++pos_; return node; }
        while (true) {
            auto value = ParseValue();
            if (!value) return nullptr;
            node->arrayValue.push_back(value);
            SkipWhitespace();
            char c = Peek();
            if (c == ',') { ++pos_; continue; }
            if (c == ']') { ++pos_; break; }
            return Fail("expected ',' or ']'");
        }
        return node;
    }

    std::shared_ptr<JsonValue> ParseString() {
        auto node = std::make_shared<JsonValue>();
        node->type = JsonType::String;
        ++pos_;  // 여는 따옴표
        std::string out;
        while (!Eof()) {
            char c = text_[pos_++];
            if (c == '"') {
                node->stringValue = std::move(out);
                return node;
            }
            if (c == '\\') {
                if (Eof()) return Fail("bad escape");
                char e = text_[pos_++];
                switch (e) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/'); break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        // \uXXXX : 4자리 hex 를 UTF-8 로 인코딩(기본 다국어 평면).
                        if (pos_ + 4 > text_.size()) return Fail("bad \\u");
                        unsigned int cp = 0;
                        for (int i = 0; i < 4; ++i) {
                            char h = text_[pos_++];
                            cp <<= 4;
                            if (h >= '0' && h <= '9') cp |= (h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= (h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') cp |= (h - 'A' + 10);
                            else return Fail("bad hex");
                        }
                        // UTF-8 인코딩(서러게이트 페어는 단순화를 위해 미처리).
                        if (cp < 0x80) {
                            out.push_back(static_cast<char>(cp));
                        } else if (cp < 0x800) {
                            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        } else {
                            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        }
                        break;
                    }
                    default: return Fail("unknown escape");
                }
            } else {
                out.push_back(c);
            }
        }
        return Fail("unterminated string");
    }

    std::shared_ptr<JsonValue> ParseNumber() {
        size_t start = pos_;
        if (Peek() == '-') ++pos_;
        while (!Eof()) {
            char c = text_[pos_];
            if ((c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' ||
                c == '+' || c == '-') {
                ++pos_;
            } else {
                break;
            }
        }
        if (pos_ == start) return Fail("bad number");
        auto node = std::make_shared<JsonValue>();
        node->type = JsonType::Number;
        std::string numStr = text_.substr(start, pos_ - start);
        node->numberValue = std::strtod(numStr.c_str(), nullptr);
        return node;
    }

    std::shared_ptr<JsonValue> ParseBool() {
        if (text_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            auto node = std::make_shared<JsonValue>();
            node->type = JsonType::Bool;
            node->boolValue = true;
            return node;
        }
        if (text_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            auto node = std::make_shared<JsonValue>();
            node->type = JsonType::Bool;
            node->boolValue = false;
            return node;
        }
        return Fail("bad bool");
    }

    std::shared_ptr<JsonValue> ParseNull() {
        if (text_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            auto node = std::make_shared<JsonValue>();
            node->type = JsonType::Null;
            return node;
        }
        return Fail("bad null");
    }
};

}  // namespace

JsonParseResult ParseJson(const std::string& text) {
    if (text.empty()) {
        JsonParseResult r;
        r.ok = false;
        r.error = "empty input";
        return r;
    }
    Parser parser(text);
    return parser.Run();
}

}  // namespace pawprint
