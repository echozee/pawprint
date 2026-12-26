// enrich/enrich.h
// 수집 이벤트 보강. 두 단계로 나눈다.
//  1) EnrichImmediate — 수집 스레드에서 이벤트 수신 직후 호출. 프로세스가 아직 살아 있을 때
//     조회해야 하는 것을 처리한다: 경로 정규화, pid→프로세스 캐시(이미지/GUID/사용자) 갱신,
//     부모 이미지·부모 GUID·행위자 이미지·사용자 SID 채움.
//  2) Enrich — 전송 직전 배치에서 호출. 비용이 큰 것을 처리한다: event_id(UUID), 호스트 식별,
//     SHA-256 해시(CNG/BCrypt), Authenticode 서명 검증(내장 서명 → 카탈로그 서명).
#pragma once

#include <string>
#include <unordered_map>
#include <vector>
#include <utility>
#include <cstdint>
#include "../../common/contract.h"
#include "../../common/raii.h"

namespace pawprint {

// 호스트 식별 정보(enroll 또는 상태 로드 이후 설정).
struct HostIdentity {
    std::string hostId;
    std::string hostname;
    std::string sensorVersion;
};

class Enricher {
public:
    Enricher() = default;

    // 장치 경로 맵(\Device\HarddiskVolumeN → X:)과 SystemRoot 를 준비한다. 서비스 시작 시 1회.
    void Initialize();

    // 호스트 식별 설정.
    void SetHostIdentity(const HostIdentity& id) { host_ = id; }

    // 1단계 보강(수집 스레드, 즉시). 실패 항목은 비워두고 계속 진행.
    void EnrichImmediate(Event& ev);

    // 2단계 보강(전송 스레드, 배치). 실패 항목은 비워두고 계속 진행.
    void Enrich(Event& ev);

    // ── 하위 유틸(테스트/재사용) ──
    // 파일 SHA-256 을 hex 로 계산. 실패 시 빈 문자열.
    static std::string ComputeFileSha256(const std::wstring& path);

    // Authenticode 검증 결과를 계약 signature_status 문자열로 반환.
    // 내장 서명이 없으면(TRUST_E_NOSIGNATURE) 시스템 카탈로그 서명까지 확인한다.
    // (Windows 시스템 바이너리 대부분은 카탈로그 서명이라 파일 단위 검증만으로는 "unsigned" 로 오판된다.)
    static std::string VerifyAuthenticode(const std::wstring& path);

    // SID 문자열(S-1-5-...) → "DOMAIN\user" 형식 이름. 실패 시 빈 문자열.
    static std::string LookupSidName(const std::string& sidString);

    // 새 UUID 문자열 생성.
    static std::string NewUuid();

    // 커널이 넘긴 NT 경로를 Win32 경로로 정규화한다. 모르는 형식은 그대로 돌려준다.
    //   "\??\C:\x"                  → "C:\x"
    //   "\\?\C:\x"                  → "C:\x"   (물음표 앞에 백슬래시 두 개)
    //   "\SystemRoot\x"             → "C:\Windows\x"
    //   "\Device\HarddiskVolume3\x" → "C:\x"   (QueryDosDevice 맵)
    //   "\Device\Mup\srv\share"     → UNC 경로 "\\srv\share"
    std::string NormalizePath(const std::string& ntPath);

    // 레지스트리 NT 키 경로를 관용 표기로 정규화한다(Sigma 룰 표기와 일치).
    //   "\REGISTRY\MACHINE\x" → "HKLM\x",  "\REGISTRY\USER\x" → "HKU\x"
    static std::string NormalizeRegistryKey(const std::string& ntKey);

private:
    // pid 단위 캐시 항목. process_create 에서 채우고 process_terminate 에서 지운다.
    struct ProcessInfo {
        std::string imagePath;   // 정규화된 Win32 경로
        std::string guid;        // process_guid(커널 GUID 또는 서비스 발급 UUID)
        std::string userSid;     // S-1-5-...
        std::string userName;    // 도메인\사용자
        std::string integrity;   // 커널(v2)이 process_create 에 준 무결성 레벨. 없으면 빈 값
    };

    // pid 캐시 조회. 없으면 OS 에 직접 질의(센서 시작 전부터 떠 있던 프로세스)해 캐시에 넣는다.
    // 호출자가 cacheLock_ 을 잡고 있어야 한다.
    ProcessInfo& LookupProcessLocked(uint32_t pid);

    // 살아 있는 프로세스의 이미지 경로(Win32)를 조회. 실패 시 빈 문자열.
    static std::string QueryProcessImage(uint32_t pid);
    // 살아 있는 프로세스의 기본 토큰 사용자 SID 를 조회. 실패 시 빈 문자열.
    static std::string QueryProcessUserSid(uint32_t pid);

    // QueryDosDevice 로 장치 경로 맵을 다시 만든다(force=false 면 짧은 주기 제한 적용).
    void RefreshDeviceMap(bool force);

    // 내장 Authenticode 검증. 서명이 전혀 없으면 noSignature=true.
    static std::string VerifyEmbeddedSignature(const std::wstring& path, bool& noSignature);
    // 시스템 카탈로그(CryptCATAdmin) 서명 검증.
    static std::string VerifyCatalogSignature(const std::wstring& path);

    HostIdentity host_;

    CriticalSection cacheLock_;
    std::unordered_map<uint32_t, ProcessInfo> procCache_;
    // 이미지 경로 → (sha256, signature) 캐시(동일 바이너리 반복 비용 절감).
    std::unordered_map<std::string, std::pair<std::string, std::string>> imageCache_;

    CriticalSection deviceLock_;
    std::vector<std::pair<std::string, std::string>> deviceMap_;  // ("\Device\HarddiskVolume3", "C:")
    std::string systemRoot_;                                       // "C:\Windows"
    unsigned long long lastDeviceRefreshTick_ = 0;
};

}  // namespace pawprint
