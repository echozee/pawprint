// selfprotect/selfprotect.cpp
// selfprotect.h 구현. M1 에서는 SCM 자동 재시작 복구 액션만 실제 구성한다.
#include "selfprotect.h"
#include "../../common/logging.h"
#include "../../common/raii.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace pawprint {

bool SelfProtect::Initialize(const std::wstring& serviceName) {
    // 실제 변조 방지(핸들 보호/DACL 강화/워치독)는 운영 빌드에서 구현(헤더 주석 참고).
    bool ok = ConfigureAutoRestart(serviceName);
    PAW_LOG_INFO("selfprotect init (auto-restart=%d, tamper-protection=scaffold)", ok ? 1 : 0);
    return ok;
}

bool SelfProtect::ConfigureAutoRestart(const std::wstring& serviceName) {
    // SCM 열기.
    UniqueServiceHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS));
    if (!scm.valid()) {
        PAW_LOG_ERROR("OpenSCManager failed: %lu", GetLastError());
        return false;
    }
    UniqueServiceHandle svc(OpenServiceW(scm.get(), serviceName.c_str(),
                                         SERVICE_ALL_ACCESS));
    if (!svc.valid()) {
        PAW_LOG_ERROR("OpenService failed: %lu", GetLastError());
        return false;
    }

    // 실패 시 재시작 액션 3단계(1s, 5s, 10s) + 리셋 주기 1일.
    SC_ACTION actions[3];
    actions[0].Type = SC_ACTION_RESTART; actions[0].Delay = 1000;
    actions[1].Type = SC_ACTION_RESTART; actions[1].Delay = 5000;
    actions[2].Type = SC_ACTION_RESTART; actions[2].Delay = 10000;

    SERVICE_FAILURE_ACTIONSW fa = {};
    fa.dwResetPeriod = 86400;      // 1일
    fa.lpRebootMsg = nullptr;
    fa.lpCommand = nullptr;
    fa.cActions = 3;
    fa.lpsaActions = actions;

    if (!ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_FAILURE_ACTIONS, &fa)) {
        PAW_LOG_ERROR("ChangeServiceConfig2(FAILURE_ACTIONS) failed: %lu", GetLastError());
        return false;
    }
    return true;
}

}  // namespace pawprint
