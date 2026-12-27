# 수집 정책 · 베이스라인 활동 · 활동 타임라인 설계

작성 2026-10-24. 대상 컴포넌트: 센서(C++) · 서버(Go) · 콘솔(HTML).

## 1. 배경과 문제

지금 Pawprint 는 **탐지 룰**(위협 판정)만 있다. "무엇을 수집할지"는 드라이버 C++ 에 하드코딩돼 있고,
"위협은 아니지만 기록·조사에 중요한 정상 행위"를 다루는 계층이 없다. 성숙한 EDR 은 두 계층을 분리한다.

| 계층 | 질문 | 산출물 | 비유 |
|------|------|--------|------|
| 수집 정책(Collection Policy) | 어떤 행위를 **잡을 것인가** | 원시 텔레메트리 | Sysmon 설정 |
| 탐지(Detection) | 무엇이 **위협인가** | 위협(Threat) | Sigma 룰 |
| 베이스라인(Baseline) | 무엇을 **기록·주목할 것인가** | 활동(Activity) | 감사/타임라인 |

이 설계는 세 가지를 추가한다.

1. **데이터 기반 수집 정책** — 재빌드 없이 수집 범위를 조정.
2. **베이스라인(informational) 룰 티어** — 정상 행위를 활동(Activity)으로 태깅.
3. **활동 타임라인** — 콘솔에서 위협과 분리된 활동 뷰.

## 2. 데이터 모델

### 2.1 수집 정책 (contract.CollectionPolicy)

```
version          int              정책 버전
event_types      map[string]bool  이벤트 타입별 수집 on/off
file_extensions  []string         file_event 수집 대상 확장자(소문자, 점 포함). 비면 전체
max_queue        int              센서 큐 상한
heartbeat_ms     int              하트비트 주기
```

기본값: 모든 타입 on. `file_extensions` = 실행/스크립트 계열만(.exe .dll .sys .ps1 .bat .cmd .vbs .js .jse .wsf .hta .lnk .scr).
→ 파일 이벤트 폭주(전량 수집)를 실행 가능 산출물로 좁힌다.

적용 지점:
- **센서**(지금 구현): `AgentConfig.collection` 이 레지스트리 `HKLM\SOFTWARE\Pawprint\Sensor` 의
  `DisabledEventTypes`(CSV), `FileExtAllow`(CSV) 로 오버라이드. `OnEvent` 에서 큐 적재 전 필터.
- **서버**: `GET /api/policy` 로 현재 정책 제공(콘솔 가시성). 향후 서버→센서 푸시로 확장.
- **드라이버**(향후): 통신 포트로 정책 하달해 커널단에서 1차 필터(현재는 ASEP/LSASS 하드코딩 유지).

### 2.2 활동 (store.Activity)

```
activity_id       string
rule_id           string     예: PAW-B-0001
rule_name         string
category          string     persistence/execution/logon/discovery/lateral ...
severity          string     "info"
host_id           string
attack_technique  []string
summary           string
created_at        time
```

위협(Threat)과 별개 저장. 위험 점수에 영향을 주지 않는다(정상 행위이므로).

## 3. 베이스라인 룰 (서버 내장, Kind="baseline", severity="info")

| 룰 ID | 이름 | 이벤트 | ATT&CK | category |
|-------|------|--------|--------|----------|
| PAW-B-0001 | 서비스 설치 | service_install | T1543.003 | persistence |
| PAW-B-0002 | 예약 작업 생성 | scheduled_task | T1053.005 | persistence |
| PAW-B-0003 | 원격 로그온(RDP) | auth_logon(logon_type=10) | T1021.001 | lateral |
| PAW-B-0004 | 새 커널 드라이버 로드 | image_load(is_driver, 미서명) | T1543.003 | persistence |
| PAW-B-0005 | 원격 스레드 생성 | thread_create(드라이버가 자식 초기 스레드는 제외) | T1055 | defense-evasion |
| PAW-B-0006 | DNS 질의 | dns_query | T1071.004 | c2 |

탐지 룰(Kind="threat")은 기존 5개 유지. 룰에 `Kind`, `Category` 필드 추가.

## 4. API

| 메서드 | 경로 | 설명 |
|--------|------|------|
| GET | /api/activity | 베이스라인 활동 타임라인(최신순) |
| GET | /api/policy | 현재 수집 정책 |
| POST | /api/policy | 수집 정책 갱신(메모리) |

기존 `/api/threats`, `/api/detections` 는 위협/탐지 전용으로 유지.

## 5. 콘솔

좌측 내비에 **활동(Activity)** 추가(탐지·조사 아래). 위협과 분리된 타임라인 UI:
카테고리/ATT&CK 배지 + 시간축. 현재 콘솔은 정적 목업이므로 동일 스타일의 샘플로 구현하고,
라이브 데이터(`/api/activity`) 연동은 콘솔 전체 라이브화 작업에서 함께 진행한다.

## 6. 변경 파일

- `server/internal/contract/collection.go` (신규) — CollectionPolicy, 심각도 상수.
- `server/internal/store/store.go` — Activity 타입, AddActivity/Activities, Policy/SetPolicy, 인터페이스 확장.
- `server/internal/detect/detect.go` — Rule.Kind/Category, 베이스라인 룰 6개, Evaluate 분기.
- `server/internal/apisvc/apisvc.go` — /api/activity, /api/policy 라우트·핸들러.
- `agent/service/config.h` / `config.cpp` — CollectionPolicy 구조·로드.
- `agent/service/main.cpp` — OnEvent 정책 필터.
- `prototype/server-ui.html` — 활동 뷰.
```
