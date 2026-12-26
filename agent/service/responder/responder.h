// responder/responder.h
// 서버 명령 실행기. 모든 명령은 ed25519 서명 검증 후 실행한다.
//  KILL_PROCESS / COLLECT_FILE / DELETE_FILE / BLOCK_NETWORK / ISOLATE_HOST / UNISOLATE_HOST
#pragma once

#include <string>
#include "../../common/contract.h"
#include "../../common/raii.h"
#include "../../driver/event_format.h"

namespace pawprint {

// 드라이버 명령 포트 채널(FilterConnectCommunicationPort + FilterSendMessage).
class DriverChannel {
public:
    DriverChannel() = default;
    ~DriverChannel() = default;

    // 명령 포트 연결.
    bool Connect();
    // 명령 전송(reply 로 결과 상태 수신). 성공 여부 반환.
    bool SendCommand(const PAW_COMMAND_MSG& msg, PAW_COMMAND_REPLY& reply);
    bool Connected() const { return port_.valid(); }

private:
    UniqueHandle port_;
};

// 명령 실행기.
class Responder {
public:
    Responder() = default;

    // 드라이버 채널 연결(격리/차단/드라이버 폴백 종료에 필요).
    bool Init(const std::string& serverPublicKeyB64, const std::wstring& stateDir);

    // 명령 1건 실행. 결과(CommandResult)를 채워 반환. 서명 검증 실패 시 FAILED.
    CommandResult Execute(const Command& cmd);

private:
    // 각 명령 핸들러.
    CommandResult KillProcess(const Command& cmd);
    CommandResult CollectFile(const Command& cmd);
    CommandResult DeleteFileCmd(const Command& cmd);
    CommandResult BlockNetwork(const Command& cmd);
    CommandResult IsolateHost(const Command& cmd, bool isolate);

    // ed25519 서명 검증(서버 공개키). 스캐폴드: 벤더드 ed25519 필요(README 참고).
    bool VerifySignature(const Command& cmd);

    DriverChannel driver_;
    std::string serverPublicKeyB64_;
    std::wstring stateDir_;
};

}  // namespace pawprint
