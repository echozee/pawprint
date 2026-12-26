// config.h
// 서비스 전역 설정. 레지스트리/파일에서 로드하거나 기본값을 쓴다.
#pragma once

#include <string>
#include <cstdint>
#include <set>
#include <vector>

namespace pawprint {

// 센서 버전 문자열(계약 sensor_version). 1.3.0-m6: 수집 등급제 실측 튜닝 —
// SUP-0001 경로 기반 전환(.sys 제외)·SUP-0003 EdgeUpdate 억제,
// 미업로드 T2 보관 만료(retention.context_hours, 기본 72h).
constexpr const char* PAW_SENSOR_VERSION = "pawprint-sensor/1.3.0-m6";

// Event 전방 선언(수집 정책 판정용). 정의는 common/contract.h.
struct Event;

// 수집 정책(데이터 기반). 재빌드 없이 레지스트리로 조정한다(Sysmon 설정에 해당).
//   HKLM\SOFTWARE\Pawprint\Sensor\DisabledEventTypes (REG_SZ, CSV) — 수집 제외 타입
//   HKLM\SOFTWARE\Pawprint\Sensor\FileExtAllow       (REG_SZ, CSV) — file_event 허용 확장자
struct CollectionPolicy {
    // 비활성화할 이벤트 타입(소문자 event_type). 비면 전체 수집.
    std::set<std::string> disabledTypes;
    // file_event 수집 대상 확장자(소문자, 점 포함). 비면 전체 수집.
    std::vector<std::string> fileExtAllow;

    // 기본값 로드(실행/스크립트 계열 확장자로 file_event 폭주 억제).
    void LoadDefaults();
    // 이벤트 1건을 수집(전송 큐 적재)할지 판정. true 면 수집.
    bool ShouldCollect(const Event& ev) const;
};

// 서비스 설정값. 모든 경로/엔드포인트는 여기 모은다.
struct AgentConfig {
    // 서버 베이스 URL(예: "http://127.0.0.1:8080"). 끝에 슬래시 없이.
    std::string serverBaseUrl = "http://127.0.0.1:8080";

    // 등록 토큰(최초 enroll 1회용). 설치 시 주입.
    std::string enrollToken;

    // 로컬 상태 보관 디렉터리(events.db, agent.state, 로그).
    std::wstring stateDir = L"C:\\ProgramData\\Pawprint";

    // 업로드 배치 크기 / 저장소 플러시 주기(ms). 업로드 주기는 번들 collection.upload 가 정한다.
    uint32_t batchMaxEvents = 256;
    uint32_t batchFlushMs = 1000;

    // 하트비트 주기(ms).
    uint32_t heartbeatMs = 30000;

    // 명령 폴링 주기(ms).
    uint32_t commandPollMs = 5000;

    // 서버 ed25519 공개키(base64). 명령 서명 검증용. 설치 시 주입.
    std::string serverPublicKeyB64;

    // 로그 파일 경로.
    std::wstring logPath = L"C:\\ProgramData\\Pawprint\\pawprint-sensor.log";

    // 로컬 룰 번들 경로 후보(우선순위 순). LoadDefaultsAndOverrides 가 채운다:
    //   1) <stateDir>\localrules.json          서버가 내려준 캐시(향후)
    //   2) 레지스트리 LocalRulesPath            수동 지정
    //   3) <실행 파일 폴더>\rules\localrules.json 설치본 동봉
    std::vector<std::wstring> localRulesPaths;

    // 수집 정책(데이터 기반). LoadDefaultsAndOverrides 에서 기본값+레지스트리 로드.
    CollectionPolicy collection;

    // 설정 로드. 실패해도 기본값으로 동작하므로 void.
    void LoadDefaultsAndOverrides();
};

}  // namespace pawprint
