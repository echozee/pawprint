# 수집 등급제 + 로컬 SQLite 저장소 (COLLECTION_TIERS)

작성 2026-11-04. HANDOFF §6 의 결정을 옮겨 상세화한 구현 명세.
결정 확정(11-04): 업로드 모드 기본값 **core**, SQLite amalgamation 정적 링크,
파일 구조 `agent/service/collection/`(등급 판정) + `agent/service/store/`(저장·업로드) 승인.

## 1. 배경

센서가 모든 행위를 서버로 보내는 과도기 구조는 전송량의 85% 가 image_load 였고, 로컬 룰과
서버 룰이 같은 단일 이벤트를 이중 탐지했다. 등급제의 원칙:

- **로컬에서 먼저 보고**(로컬 룰), 매칭된 것 + 전후 문맥을 1차로 서버에 보낸다.
- 서버는 받은 core/alert 이벤트로 **호스트 간 관계·시간 순서**(상관 탐지)를 본다.
- 로그는 무조건 로컬 DB 에 쓰고, 업로드는 별도 주기에 옵션대로 고른다(사용자 과거 개발 경험).
- 메모리 큐·파일 스풀·문맥 링은 SQLite 저장소가 완성되면 제거한다.

## 2. 등급 정의

| 등급 | 이름 | 대상 | 전송 |
|---|---|---|---|
| T0 | alert | 로컬 룰(tag/kill)에 걸린 이벤트 | 즉시(업로더를 바로 깨움) |
| T1 | core | process_create/terminate, network_connect, dns_query, registry_event, process_access, named_pipe, service_install, scheduled_task, auth_logon, wmi_activity, script_block | 업로드 주기마다 |
| T2 | context | image_load, file_event, thread_create | 평소 안 보냄. T0 발생 시 같은 프로세스·부모의 앞 60초 + 뒤 120초만 |
| T3 | drop | 등급표 밖 타입, 억제(suppress) 매칭, 레지스트리 오버라이드 | DB 에도 안 씀. 타입별 건수만 heartbeat 로 보고 |

core 만으로 프로세스 트리(process_create 의 guid/부모 guid)와 호스트 관계도(network/dns/
auth_logon/named_pipe)는 그려진다. 빠지는 것은 노드 상세(DLL/파일 목록)뿐이며 위협 주변에서만 보인다.

## 3. 판정 순서 (`collection/tier.cpp` TierClassifier)

1. **로컬 룰 tag/kill 매칭 → T0.** 억제보다 우선(탐지는 절대 버리지 않는다).
2. **억제(suppress) 매칭 → T3.** 번들 `collection.suppress`, when/unless 문법 재사용.
3. **collect 룰 매칭 → 최소 T1 보장**(기본 등급이 더 높으면 그대로).
4. **등급표(tierByType) → T1/T2.** 표에 없는 타입은 fallback(기본 drop).

레지스트리 긴급 오버라이드(DisabledEventTypes/FileExtAllow)는 판정 이전에 최우선 드롭이며
T0 도 막는다(긴급 스위치). 통계에는 포함된다.

### 기본 억제 (내장 + 번들 동봉, 11-09 실측 개정 — 번들 2026.11.09-1)
- `SUP-0001`: 윈도우 시스템 디렉터리(System32/SysWOW64/WinSxS/UUS) 모듈 image_load.
  **unless `.sys`**(PAW-C-0002 드라이버 로드 승격을 살린다).
  - 11-09 실측 개정 이유: image_load 에는 서비스가 signature_status 를 붙이지 않아
    기존 "signature_status=valid" 조건이 **한 번도 참이 된 적이 없었다**(STELLA events.db
    미업로드 T2 의 91%=29,206행이 System32 모듈). 경로 기반으로 전환.
  - **간극**: 윈도우 시스템 디렉터리에 심은 미서명 DLL 로드는 이제 T3 로 떨어진다(같은 이유로
    PAW-C-0001 승격도 원래 안 됐음 — image_load 서명 부착이 생기면 조건 복원 검토).
    그 DLL 을 만드는 file_event(PAW-C-0003)와 프로세스 흐름은 남는다.
- `SUP-0002`: pid 4(System) 발신 이벤트 전부.
- `SUP-0003`(11-09 신규): `C:\Program Files (x86)\Microsoft\EdgeUpdate\` 하위 file_event.
  Edge 업데이트 한 번에 2.5만 행(11-09 실측, 하루 적재량의 2/3). 관리자 전용 경로라 위험 낮음.
  **간극**: 이 폴더에 악성 파일을 드롭하면 못 본다(관리자 권한 필요, 기록해 두고 수용).

번들에 `collection.suppress` 가 있으면 내장 기본값을 **통째로 대체**한다(번들이 권위).

### 승격(collect) 룰 (번들 `local.mode="collect"`, 탐지 태그·로그 없음)
- `PAW-C-0001`: 미서명 또는 Temp/AppData/Users\Public 경로 모듈 로드.
- `PAW-C-0002`: 드라이버(.sys) 로드. → 서버 PAW-B-0004 커버.
- `PAW-C-0003`: 실행 계열 확장자 file_event 생성·이름변경.
- `PAW-C-0004`: 원격 스레드 생성(드라이버가 이미 원격만 보고). → 서버 PAW-B-0005, PAW-R-0045 커버.
- `PAW-C-0005`(11-05): 시작 폴더(Start Menu\Programs\Startup) 파일 생성·쓰기·이름변경. → PAW-R-0024.
- `PAW-C-0006`(11-05): System32 접근성 바이너리(sethc/utilman 등 7종) 파일 교체. → PAW-R-0027.
- `PAW-C-0007`(11-05): 관리 공유(admin$/c$/d$) 파일 쓰기. → PAW-R-0084.
- `PAW-C-0008`(11-05): 랜섬 확장자 rename + 랜섬노트 파일명 키워드. → PAW-R-0123.
- `PAW-C-0009`(11-05): 비시스템 드라이브(E:~Z:) 파일 생성·쓰기(robocopy 등 unless). → PAW-R-0112.

**확장자 화이트리스트 보강(11-05, 센서 1.3.0-m4)**: 위 승격 룰이 보려면 file_event 가
`fileExtAllow`(config.cpp)를 먼저 통과해야 하므로 `.msi`(0084)·`.vbe`(0024)·랜섬 확장자 35종(0123)을
기본값에 추가했다(서버 DefaultCollectionPolicy 도 동일하게 동기화). **남은 간극**: 랜섬노트 `.txt/.html`
은 볼륨 폭주 위험으로 화이트리스트에 넣지 않아 노트 커버리지는 `.hta` 만이다. PAW-R-0123 의 sel_ext
(확장자 rename)는 전부 커버되므로 실효 탐지력 손실은 작다.

## 4. 번들 `collection` 블록 형식

```json
"collection": {
  "tiers": {
    "core": ["process_create", "..."],
    "context": ["image_load", "file_event", "thread_create"],
    "fallback": "drop"
  },
  "context_window": { "before_sec": 60, "after_sec": 120 },
  "upload": { "mode": "core", "interval_ms": 5000 },
  "retention": { "hours": 24, "context_hours": 72, "db_max_mb": 1024 },
  "suppress": [ { "id", "name", "event_type"("*"=전체), "when", "unless"(선택) } ]
}
```

- 블록·항목이 없으면 내장 기본값(`CollectionBlock::LoadDefaults`, collection/tier.cpp).
- 깨진 항목은 경고 후 기본값 유지(번들 전체를 실패시키지 않는다).
- upload.mode: `alert_only`(T0+연관 문맥만) / `core`(**기본값**: + T1 전부) / `full`(미업로드 전부).
- 출처 우선순위: 서버 캐시 번들 → 설치본 동봉 번들 → 내장 기본값. `/api/policy` 확장 예정.

## 5. 서버 계약 변경

- 이벤트 공통 필드 `tier`("alert"/"core"/"context"). 빈 값·없음 = 과거 센서(하위 호환).
- heartbeat 에 `tier_alert/tier_core/tier_context/tier_dropped`(기동 후 누계),
  `dropped_by_type`(타입별 T3 건수 객체). → 서버 `/api/hosts` 노출 예정.
- T2 의존 서버 룰 8개(PAW-B-0004/0005, PAW-R-0024/0027/0045/0084/0112/0123)는 승격(collect)
  룰로 센서에 내려야 한다(§7 할 일).

## 6. 저장·업로드·정리 (SQLite, `store/` — 구현 예정)

1. **저장**: 이벤트 → 로컬 룰 평가 → 등급 → T3 제외 전부 SQLite
   `C:\ProgramData\Pawprint\events.db`(WAL, 1초마다 한 트랜잭션).
   열: 순번, 시각, 타입, pid, process_guid, 부모 guid, 등급, 업로드 여부, 본문 JSON.
2. **업로드**: 평소 `upload.interval_ms`(5초), T0 발생 시 즉시 1회. 모드별 선별 후
   보낸 행은 플래그만 켠다. T0 업로드 시 같은 프로세스·부모의 T2 를
   앞 before_sec/뒤 after_sec 범위로 함께 올린다(뒤쪽은 창 만료 시 재조회).
3. **정리**: 10분마다 ① 업로드된 행 중 retention.hours 지난 것 삭제 ② 미업로드 T2 중
   retention.context_hours(기본 72h) 지난 것 삭제(11-09 신설, Cleanup 1-b) ③ db_max_mb 초과 시
   오래된 것부터 삭제.
4. **의존성**: SQLite amalgamation(`agent/third_party/sqlite/sqlite3.c|h`) 정적 링크.
   CMake 가 파일 존재 시에만 store 를 켠다(없으면 빌드는 과도기 경로로 계속 성공).
5. 완성되면 메모리 큐(10만 건 상한)·파일 스풀(spool/)을 제거하고 main.cpp 업로더를 재작성한다.
   조사 명령("이 호스트 pid N 전후 다 올려")은 DB 조회로 응답(`/api/commands` 채널).

## 7. 구현 상태

- **완료(11-04, 단계 ①)**: Tier/CollectionBlock 데이터 모델(matcher.h), TierClassifier + 통계
  (collection/tier.*), 번들 collect 모드·collection 블록 파싱(bundle.cpp), 이벤트 `tier` 필드·
  heartbeat 통계 직렬화(contract), main.cpp 판정 연결, 번들 2026.11.04-1(collect 4종·suppress 2종),
  PawRulesTest 등급 케이스 11종(총 36 케이스 통과).
- **완료(11-05, 단계 ②③)**: `store/eventstore.*`(SQLite WAL, `C:\ProgramData\Pawprint\events.db`).
  - 흐름: OnEvent(등급 판정) → `Append`(메모리 버퍼, 상한 2만) → SenderThread 1초 틱마다
    `FlushPending`(2단계 보강 후 한 트랜잭션) → 주기(5초)/T0 즉시 `UploadOnce` → `MarkUploaded`
    → 10분마다 `Cleanup`(업로드됨+보관 경과 삭제, 용량 초과 시 오래된 10% 삭제, incremental_vacuum).
  - T0 문맥: 업로드된 alert 별 PendingContext(최대 64)로 창(before/after+여유 5초)이 닫힐 때까지
    같은 guid·부모 guid 의 T2 를 따라 올린다. full 모드에선 자연 소멸.
  - **메모리 큐·파일 스풀 제거**(spool.cpp/h 삭제, config spoolMaxBytes 제거). 오프라인이어도
    행이 DB 에 남아 재시도·재기동에 안전. heartbeat queue_len=미업로드 행 수,
    dropped=드라이버 링 유실+저장소 유실 누계. 전송 본문의 dropped 는 0 고정.
  - SQLite 는 amalgamation 정적 링크(THREADSAFE=1, OMIT_LOAD_EXTENSION, DQS=0). 열기 실패 시
    이벤트 유실(heartbeat dropped 로 관측) — 의도된 단순화.
  - 스모크 테스트 14 케이스 통과(scratchpad, 적재→선별(3모드)→문맥 창/범위→플래그→정리).
  - 센서 1.3.0-m3, 설치본 재빌드(814KB). **STELLA 설치 검증은 아직**.
- **완료(11-05, 서버 ④)**: 이벤트 `tier` 파싱(contract.EventCommon.Tier) → Detection.tier 로
  `/api/detections`·피드·로그에 표시. heartbeat tier_*·dropped_by_type·queue_len·dropped·driver_ok 를
  store.Host 에 반영(ApplyHeartbeat)해 `/api/hosts` 노출. `/api/policy` 에 `collection` 블록
  (번들 §4 와 동일 형식, suppress 는 RawMessage 원문 보관) + upload.mode/tiers.fallback 검증.
  기본값은 contract.DefaultCollectionBlock(). 로컬 스모크(:18090)로 heartbeat→hosts, tier=alert
  탐지, policy GET/POST/400 전부 확인. **서버 VM 재배포는 아직**(VM 안 닿음).
- **완료(11-05, ⑤ 승격 이관)**: T2 의존 서버 룰 8개를 승격 룰 PAW-C-0005~0009 로 이관(§3),
  화이트리스트 보강(센서 1.3.0-m4, 번들 2026.11.05-1). PawRulesTest 42/42(승격 케이스 6종 추가).
  설치본 816,400B 재빌드(11-05 23:13).
- **완료(11-06, ⑥ 실측)**: STELLA 1.3.0-m4 설치, 서버 재배포(80e3593e…). certutil 발화 →
  서버 탐지 1~2초(T0 즉시 업로드), T2 승격 실측(thread_create → PAW-B-0005 활동). heartbeat
  통계(기동 ~30분): alert 13 / core 957 / context 3,148 / drop 31,794(suppress 효과 확인).
  추가로 프로세스 계보 API(`/api/process-tree`) + 콘솔 다이어그램(HANDOFF §2.1-추가4).
- **미구현**: 조사 명령(DB 범위 질의→업로드), 문맥(T2) 창 업로드의 실발화 샘플 관측.

- **완료(11-09, 실측 튜닝)**: STELLA events.db 4일치(63,387행, 66MB) 분석으로 §3 억제 개정
  (SUP-0001 경로 기반+UUS/WinSxS+unless .sys, SUP-0003 EdgeUpdate) 및 **미업로드 T2 보관 만료**
  신설: `retention.context_hours`(기본 72h) — 기존엔 미업로드 T2 가 1GB 캡까지 무한 보관됐다
  (11-05 행이 11-09 까지 잔존). Cleanup 1-b 단계로 삭제. 센서 1.3.0-m6, 번들 2026.11.09-1,
  PawRulesTest 46/46(억제 케이스 4종 추가), STELLA 배포·발화 검증 완료.

## 8. 미결(실측 후 조정할 제안값)

- 보관: 업로드됨 24시간 · 미업로드 T2 72시간(11-09 신설) · DB 1GB 상한 — 억제 강화 후 적재량 재실측.
- 문맥 창 앞 60초/뒤 120초, 문맥 범위 "자기+부모"(형제 제외).
- image_load 에 signature_status 부착(서비스 2단계 보강) — 생기면 SUP-0001 서명 조건 복원 검토.
