// transport/http_transport.h
// WinHTTP 기반 HTTP+JSON 트랜스포트(ITransport 구현). TLS 지원.
#pragma once

#include "transport.h"
#include <string>

namespace pawprint {

// WinHTTP 세션/연결을 RAII 로 관리하는 HTTP 트랜스포트.
class HttpTransport : public ITransport {
public:
    explicit HttpTransport(const std::string& baseUrl);
    ~HttpTransport() override;

    HttpTransport(const HttpTransport&) = delete;
    HttpTransport& operator=(const HttpTransport&) = delete;

    TransportResult Enroll(const EnrollRequest& req, EnrollReply& reply) override;
    TransportResult SendEvents(const std::vector<Event>& events, uint32_t dropped) override;
    TransportResult SendRawEvents(const std::string& jsonBody) override;
    TransportResult SendHeartbeat(const Heartbeat& hb) override;
    TransportResult PollCommands(const std::string& hostId,
                                 std::vector<Command>& outCommands) override;
    TransportResult SendResult(const CommandResult& result) override;
    void SetAuthToken(const std::string& token) override;

private:
    // 공통 요청 실행. method = "GET"/"POST". path 는 "/v1/..." 형식.
    TransportResult DoRequest(const wchar_t* method, const std::string& path,
                              const std::string& jsonBody);

    std::string baseUrl_;
    std::wstring host_;
    std::wstring urlPathPrefix_;
    int port_ = 80;
    bool https_ = false;
    std::string authToken_;
};

}  // namespace pawprint
