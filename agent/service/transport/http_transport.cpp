// transport/http_transport.cpp
// WinHTTP 구현. 요청/응답 JSON. 핸들은 전부 RAII 로 관리(raw handle 금지).
#include "http_transport.h"
#include "../../common/logging.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>

namespace pawprint {

namespace {

// WINHTTP 핸들 RAII 래퍼(WinHttpCloseHandle).
class WinHttpHandle {
public:
    WinHttpHandle() : handle_(nullptr) {}
    explicit WinHttpHandle(HINTERNET h) : handle_(h) {}
    ~WinHttpHandle() { reset(); }

    WinHttpHandle(const WinHttpHandle&) = delete;
    WinHttpHandle& operator=(const WinHttpHandle&) = delete;
    WinHttpHandle(WinHttpHandle&& o) noexcept : handle_(o.handle_) { o.handle_ = nullptr; }

    void reset(HINTERNET h = nullptr) {
        if (handle_ != nullptr) WinHttpCloseHandle(handle_);
        handle_ = h;
    }
    HINTERNET get() const { return handle_; }
    bool valid() const { return handle_ != nullptr; }

private:
    HINTERNET handle_;
};

// UTF-8 → UTF-16 변환(버퍼 크기 체크 포함).
std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (needed <= 0) return std::wstring();
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &out[0], needed);
    return out;
}

}  // namespace

HttpTransport::HttpTransport(const std::string& baseUrl) : baseUrl_(baseUrl) {
    // baseUrl 파싱(WinHttpCrackUrl). 실패 시 기본값 유지.
    std::wstring wideUrl = Utf8ToWide(baseUrl);
    URL_COMPONENTS comp = {};
    comp.dwStructSize = sizeof(comp);
    wchar_t hostBuf[256] = {};
    wchar_t pathBuf[1024] = {};
    comp.lpszHostName = hostBuf;
    comp.dwHostNameLength = ARRAYSIZE(hostBuf);
    comp.lpszUrlPath = pathBuf;
    comp.dwUrlPathLength = ARRAYSIZE(pathBuf);

    if (WinHttpCrackUrl(wideUrl.c_str(), (DWORD)wideUrl.size(), 0, &comp)) {
        host_.assign(comp.lpszHostName, comp.dwHostNameLength);
        port_ = comp.nPort;
        https_ = (comp.nScheme == INTERNET_SCHEME_HTTPS);
    } else {
        host_ = L"127.0.0.1";
        port_ = 8080;
        https_ = false;
    }
}

HttpTransport::~HttpTransport() = default;

void HttpTransport::SetAuthToken(const std::string& token) {
    authToken_ = token;
}

TransportResult HttpTransport::DoRequest(const wchar_t* method, const std::string& path,
                                         const std::string& jsonBody) {
    TransportResult result;

    // 1) 세션.
    WinHttpHandle session(WinHttpOpen(L"Pawprint-Sensor/1.0",
                                      WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                      WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session.valid()) {
        result.error = "WinHttpOpen failed";
        return result;
    }

    // 2) 연결.
    WinHttpHandle connect(WinHttpConnect(session.get(), host_.c_str(),
                                         static_cast<INTERNET_PORT>(port_), 0));
    if (!connect.valid()) {
        result.error = "WinHttpConnect failed";
        return result;
    }

    // 3) 요청 열기.
    std::wstring widePath = Utf8ToWide(path);
    DWORD flags = https_ ? WINHTTP_FLAG_SECURE : 0;
    WinHttpHandle request(WinHttpOpenRequest(connect.get(), method, widePath.c_str(),
                                             nullptr, WINHTTP_NO_REFERER,
                                             WINHTTP_DEFAULT_ACCEPT_TYPES, flags));
    if (!request.valid()) {
        result.error = "WinHttpOpenRequest failed";
        return result;
    }

    // 4) 헤더(Content-Type + Authorization).
    std::wstring headers = L"Content-Type: application/json\r\n";
    if (!authToken_.empty()) {
        headers += L"Authorization: Bearer " + Utf8ToWide(authToken_) + L"\r\n";
    }

    // 5) 전송.
    BOOL sent = WinHttpSendRequest(
        request.get(), headers.c_str(), (DWORD)-1L,
        jsonBody.empty() ? WINHTTP_NO_REQUEST_DATA : (LPVOID)jsonBody.data(),
        (DWORD)jsonBody.size(), (DWORD)jsonBody.size(), 0);
    if (!sent) {
        result.error = "WinHttpSendRequest failed";
        return result;
    }

    if (!WinHttpReceiveResponse(request.get(), nullptr)) {
        result.error = "WinHttpReceiveResponse failed";
        return result;
    }

    // 6) 상태 코드.
    DWORD statusCode = 0;
    DWORD statusSize = sizeof(statusCode);
    WinHttpQueryHeaders(request.get(),
                        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize,
                        WINHTTP_NO_HEADER_INDEX);
    result.httpStatus = static_cast<int>(statusCode);

    // 7) 본문 읽기(청크 루프, 버퍼 크기 체크).
    std::string body;
    for (;;) {
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(request.get(), &available)) {
            break;
        }
        if (available == 0) break;
        std::string chunk(available, '\0');
        DWORD read = 0;
        if (!WinHttpReadData(request.get(), &chunk[0], available, &read)) {
            break;
        }
        if (read == 0) break;
        chunk.resize(read);
        body += chunk;
    }
    result.body = std::move(body);
    result.ok = (statusCode >= 200 && statusCode < 300);
    if (!result.ok && result.error.empty()) {
        result.error = "HTTP status " + std::to_string(statusCode);
    }
    return result;
}

TransportResult HttpTransport::Enroll(const EnrollRequest& req, EnrollReply& reply) {
    TransportResult r = DoRequest(L"POST", "/v1/enroll", req.ToJson());
    if (r.ok) {
        if (!reply.FromJson(r.body)) {
            r.ok = false;
            r.error = "enroll reply parse failed";
        }
    }
    return r;
}

TransportResult HttpTransport::SendEvents(const std::vector<Event>& events, uint32_t dropped) {
    std::string body = SerializeEventBatch(events, dropped);
    return DoRequest(L"POST", "/v1/events", body);
}

TransportResult HttpTransport::SendRawEvents(const std::string& jsonBody) {
    return DoRequest(L"POST", "/v1/events", jsonBody);
}

TransportResult HttpTransport::SendHeartbeat(const Heartbeat& hb) {
    return DoRequest(L"POST", "/v1/heartbeat", hb.ToJson());
}

TransportResult HttpTransport::PollCommands(const std::string& hostId,
                                            std::vector<Command>& outCommands) {
    std::string path = "/v1/commands?host_id=" + hostId;
    TransportResult r = DoRequest(L"GET", path, std::string());
    if (r.ok) {
        if (!ParseCommandList(r.body, outCommands)) {
            r.ok = false;
            r.error = "command list parse failed";
        }
    }
    return r;
}

TransportResult HttpTransport::SendResult(const CommandResult& result) {
    return DoRequest(L"POST", "/v1/results", result.ToJson());
}

}  // namespace pawprint
