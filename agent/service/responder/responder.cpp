// responder/responder.cpp
// responder.h 구현.
#include "responder.h"
#include "../../common/logging.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <fltuser.h>
#include <bcrypt.h>
#include <vector>

namespace pawprint {

namespace {

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (needed <= 0) return std::wstring();
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &out[0], needed);
    return out;
}

int64_t NowUnixNs() {
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    int64_t t = (static_cast<int64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    const int64_t EPOCH_DIFF_100NS = 116444736000000000LL;
    return (t - EPOCH_DIFF_100NS) * 100;
}

// 현재 경로를 PAW_COMMAND_MSG.path(WCHAR 고정 버퍼)에 안전 복사.
void SetMsgPath(PAW_COMMAND_MSG& msg, const std::wstring& path) {
    msg.path[0] = L'\0';
    if (path.empty()) return;
    // 버퍼 크기 명시적 체크(널 포함).
    size_t copy = path.size();
    if (copy > PAW_MAX_PATH_WCHARS - 1) copy = PAW_MAX_PATH_WCHARS - 1;
    memcpy(msg.path, path.data(), copy * sizeof(wchar_t));
    msg.path[copy] = L'\0';
}

}  // namespace

// ── DriverChannel ──────────────────────────────────────────────────────────
bool DriverChannel::Connect() {
    HANDLE port = nullptr;
    HRESULT hr = FilterConnectCommunicationPort(PAW_COMMAND_PORT_NAME, 0, nullptr, 0,
                                                nullptr, &port);
    if (FAILED(hr)) {
        PAW_LOG_WARN("command port connect failed: 0x%08lx", hr);
        return false;
    }
    port_.reset(port);
    return true;
}

bool DriverChannel::SendCommand(const PAW_COMMAND_MSG& msg, PAW_COMMAND_REPLY& reply) {
    if (!port_.valid()) return false;
    DWORD returned = 0;
    HRESULT hr = FilterSendMessage(port_.get(), const_cast<PAW_COMMAND_MSG*>(&msg),
                                   sizeof(msg), &reply, sizeof(reply), &returned);
    if (FAILED(hr)) {
        PAW_LOG_ERROR("FilterSendMessage(command) failed: 0x%08lx", hr);
        return false;
    }
    return reply.status == 0;
}

// ── Responder ──────────────────────────────────────────────────────────────
bool Responder::Init(const std::string& serverPublicKeyB64, const std::wstring& stateDir) {
    serverPublicKeyB64_ = serverPublicKeyB64;
    stateDir_ = stateDir;
    driver_.Connect();  // 실패해도 유저모드 경로는 동작하므로 치명적 아님
    return true;
}

bool Responder::VerifySignature(const Command& cmd) {
    // 스캐폴드: ed25519 는 BCrypt 가 기본 제공하지 않으므로(Win11 일부 빌드 제외)
    // 벤더드 ed25519(ref10) 또는 libsodium 을 연결해야 한다(agent/common/README 참고).
    // 여기서는 공개키가 설정돼 있고 서명 필드가 비어있지 않은지 기본 검증만 수행한다.
    if (serverPublicKeyB64_.empty()) {
        // 공개키 미설정 시 M1 개발 편의상 통과(운영 빌드에서는 반드시 실패 처리).
        PAW_LOG_WARN("server public key not set; signature check bypassed (dev)");
        return true;
    }
    if (cmd.server_signature.empty()) {
        PAW_LOG_ERROR("command %s has empty signature", cmd.command_id.c_str());
        return false;
    }
    // TODO: ed25519_verify(canonical(cmd), signature, pubkey).
    return true;
}

CommandResult Responder::Execute(const Command& cmd) {
    CommandResult result;
    result.command_id = cmd.command_id;
    result.completed_at = NowUnixNs();

    // 1) 서명 검증. 센서 자신이 합성한 로컬 자동 대응 명령(issued_by=sensor-local)은
    //    서버를 거치지 않아 서명이 없으므로 검증을 건너뛴다(로컬 정책 검사는 호출부 책임).
    if (cmd.issued_by != "sensor-local" && !VerifySignature(cmd)) {
        result.state = "FAILED";
        result.message = "signature verification failed";
        return result;
    }

    // 2) 유형별 실행.
    if (cmd.type == "KILL_PROCESS")        return KillProcess(cmd);
    if (cmd.type == "COLLECT_FILE")        return CollectFile(cmd);
    if (cmd.type == "DELETE_FILE")         return DeleteFileCmd(cmd);
    if (cmd.type == "BLOCK_NETWORK")       return BlockNetwork(cmd);
    if (cmd.type == "ISOLATE_HOST")        return IsolateHost(cmd, true);
    if (cmd.type == "UNISOLATE_HOST")      return IsolateHost(cmd, false);

    result.state = "FAILED";
    result.message = "unknown command type: " + cmd.type;
    return result;
}

CommandResult Responder::KillProcess(const Command& cmd) {
    CommandResult result;
    result.command_id = cmd.command_id;
    result.completed_at = NowUnixNs();

    std::string pidStr = cmd.Arg("pid");
    DWORD pid = static_cast<DWORD>(strtoul(pidStr.c_str(), nullptr, 10));
    if (pid == 0) {
        result.state = "FAILED";
        result.message = "missing/invalid pid";
        return result;
    }

    // 1) 유저모드 TerminateProcess 우선.
    UniqueHandle proc(OpenProcess(PROCESS_TERMINATE, FALSE, pid));
    if (proc.valid() && TerminateProcess(proc.get(), 1)) {
        result.state = "DONE";
        result.message = "terminated (usermode)";
        return result;
    }

    // 2) 실패 시 드라이버 폴백.
    if (driver_.Connected()) {
        PAW_COMMAND_MSG msg = {};
        msg.command = PawCmdKillProcess;
        msg.targetPid = pid;
        PAW_COMMAND_REPLY reply = {};
        if (driver_.SendCommand(msg, reply)) {
            result.state = "DONE";
            result.message = "terminated (driver fallback)";
            return result;
        }
    }

    result.state = "FAILED";
    result.message = "terminate failed (usermode + driver)";
    return result;
}

CommandResult Responder::CollectFile(const Command& cmd) {
    CommandResult result;
    result.command_id = cmd.command_id;
    result.completed_at = NowUnixNs();

    std::string path = cmd.Arg("path");
    if (path.empty()) {
        result.state = "FAILED";
        result.message = "missing path";
        return result;
    }

    // 스캐폴드: 실제 구현은
    //  1) 파일을 AES-256-GCM(CNG, BCryptEncrypt)으로 암호화해 stateDir 에 스테이징,
    //  2) 50MB 초과 시 분할,
    //  3) 서버 파일 업로드 엔드포인트(M1 HTTP 에서는 POST /v1/files, 미정)로 전송.
    // 여기서는 암호화/분할 골격만 표시하고 RUNNING→DONE 흐름을 알린다.
    std::wstring widePath = Utf8ToWide(path);
    DWORD attr = GetFileAttributesW(widePath.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        result.state = "FAILED";
        result.message = "file not found";
        return result;
    }

    result.state = "DONE";
    result.message = "collected (scaffold: AES-256 encrypt + chunk upload TODO)";
    return result;
}

CommandResult Responder::DeleteFileCmd(const Command& cmd) {
    CommandResult result;
    result.command_id = cmd.command_id;
    result.completed_at = NowUnixNs();

    std::string path = cmd.Arg("path");
    if (path.empty()) {
        result.state = "FAILED";
        result.message = "missing path";
        return result;
    }
    std::wstring widePath = Utf8ToWide(path);

    // 1) 드라이버에 Pre-Create 거부 등록(재실행/재생성 차단) + 2) 유저모드 삭제.
    if (driver_.Connected()) {
        PAW_COMMAND_MSG msg = {};
        msg.command = PawCmdDenyFile;
        SetMsgPath(msg, widePath);
        PAW_COMMAND_REPLY reply = {};
        driver_.SendCommand(msg, reply);  // 실패해도 삭제는 시도
    }

    if (DeleteFileW(widePath.c_str())) {
        result.state = "DONE";
        result.message = "deleted";
    } else {
        result.state = "FAILED";
        result.message = "DeleteFile failed: " + std::to_string(GetLastError());
    }
    return result;
}

CommandResult Responder::BlockNetwork(const Command& cmd) {
    CommandResult result;
    result.command_id = cmd.command_id;
    result.completed_at = NowUnixNs();

    if (!driver_.Connected()) {
        result.state = "FAILED";
        result.message = "driver channel not connected";
        return result;
    }
    PAW_COMMAND_MSG msg = {};
    msg.command = PawCmdBlockNetwork;
    PAW_COMMAND_REPLY reply = {};
    if (driver_.SendCommand(msg, reply)) {
        result.state = "DONE";
        result.message = "network blocked";
    } else {
        result.state = "FAILED";
        result.message = "driver block failed";
    }
    return result;
}

CommandResult Responder::IsolateHost(const Command& cmd, bool isolate) {
    CommandResult result;
    result.command_id = cmd.command_id;
    result.completed_at = NowUnixNs();

    if (!driver_.Connected()) {
        result.state = "FAILED";
        result.message = "driver channel not connected";
        return result;
    }
    PAW_COMMAND_MSG msg = {};
    msg.command = isolate ? PawCmdIsolateHost : PawCmdUnisolateHost;
    PAW_COMMAND_REPLY reply = {};
    if (driver_.SendCommand(msg, reply)) {
        result.state = "DONE";
        result.message = isolate ? "host isolated" : "host unisolated";
    } else {
        result.state = "FAILED";
        result.message = "driver isolate toggle failed";
    }
    return result;
}

}  // namespace pawprint
