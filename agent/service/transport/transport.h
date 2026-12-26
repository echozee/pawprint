// transport/transport.h
// 서버 통신 추상 인터페이스. M1 은 HTTP+JSON(WinHTTP) 구현이지만, 추후 gRPC/Protobuf
// 트랜스포트로 교체할 수 있도록 인터페이스 뒤에 숨긴다.
#pragma once

#include <string>
#include <vector>
#include "../../common/contract.h"

namespace pawprint {

// 전송 결과.
struct TransportResult {
    bool ok = false;
    int httpStatus = 0;     // HTTP 상태 코드(0=연결 실패)
    std::string body;       // 응답 본문
    std::string error;      // 실패 사유
};

// 트랜스포트 인터페이스. 모든 메서드는 동기(호출 스레드에서 블로킹).
class ITransport {
public:
    virtual ~ITransport() = default;

    // 최초 등록. 성공 시 reply 에 host_id/agent_token 채움.
    virtual TransportResult Enroll(const EnrollRequest& req, EnrollReply& reply) = 0;

    // 이벤트 배치 업로드.
    virtual TransportResult SendEvents(const std::vector<Event>& events, uint32_t dropped) = 0;

    // 이미 직렬화된 이벤트 배치 본문을 그대로 /v1/events 로 전송(스풀 재전송용).
    virtual TransportResult SendRawEvents(const std::string& jsonBody) = 0;

    // 하트비트.
    virtual TransportResult SendHeartbeat(const Heartbeat& hb) = 0;

    // 명령 폴링(GET /v1/commands?host_id=...).
    virtual TransportResult PollCommands(const std::string& hostId,
                                         std::vector<Command>& outCommands) = 0;

    // 명령 결과 보고.
    virtual TransportResult SendResult(const CommandResult& result) = 0;

    // 인증 토큰 설정(enroll 이후 Authorization 헤더에 사용).
    virtual void SetAuthToken(const std::string& token) = 0;
};

}  // namespace pawprint
