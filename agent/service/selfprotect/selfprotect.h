// selfprotect/selfprotect.h
// 자기 보호 모듈(스캐폴드 + 의도 문서화).
//
// 목표: 서비스/드라이버가 공격자에 의해 종료·중지·변조되지 않도록 방어한다.
// 본 M1 범위에서는 완전 구현하지 않고 골격과 적용 지점을 문서화한다.
//
// 계획된 메커니즘(운영 빌드에서 구현):
//  1) 서비스 프로세스 보호: 드라이버 ObRegisterCallbacks 로 PawSensor.exe 핸들에 대한
//     PROCESS_TERMINATE/VM_WRITE 접근 비트 제거(현재 ob_cb 는 lsass 대상, 확장 필요).
//  2) SCM 보호: 서비스 DACL 을 강화해 STOP/DELETE 권한을 관리자에게도 제한, 중지 시 자동 재시작
//     (SERVICE_CONFIG_FAILURE_ACTIONS).
//  3) 드라이버 보호: 미니필터로 PawDrv.sys / 서비스 바이너리 / 레지스트리 키의 삭제·변경을
//     Pre 연산에서 거부(PawCmdDenyFile 와 동일 경로 재사용).
//  4) 변조 감지: 자기 바이너리 해시 주기 검증 + 서버 보고.
//  5) 워치독: 드라이버↔서비스 상호 하트비트, 한쪽 종료 시 상대가 재기동/경보.
#pragma once

#include <string>

namespace pawprint {

class SelfProtect {
public:
    SelfProtect() = default;

    // 보호 기능 초기화(스캐폴드: SCM 실패 복구 액션 등록만 실제 수행).
    bool Initialize(const std::wstring& serviceName);

    // 서비스 중지 시 자동 재시작하도록 SCM 복구 액션을 설정.
    static bool ConfigureAutoRestart(const std::wstring& serviceName);
};

}  // namespace pawprint
