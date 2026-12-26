# Pawprint EDR 센서 (Agent) — Windows

Pawprint EDR 프로젝트의 **Windows 엔드포인트 센서**. 커널 드라이버(`PawDrv.sys`)와
유저모드 서비스(`PawSensor.exe`) 두 구성요소로 이루어진다.

> **빌드 상태(2026-10-24):** Visual Studio Community 2026(v18.7, MSVC 14.51) + WDK 10.0.28000
> 환경에서 **드라이버(`PawDrv.sys` + 테스트 서명 + `pawdrv.cat`)와 서비스(`PawSensor.exe`)
> 모두 경고 0 으로 빌드 성공**했다. 아직 실제 설치/런타임 검증은 하지 않았다(§5 참고).

---

## 1. 아키텍처

```
  ┌─────────────────────────── Windows 엔드포인트 ───────────────────────────┐
  │                                                                          │
  │  PawDrv.sys (커널)                         PawSensor.exe (유저모드 서비스) │
  │  ├ process_cb  (PsSetCreateProcessNotifyRoutineEx2)                       │
  │  ├ thread_cb   (PsSetCreateThreadNotifyRoutineEx, 원격 스레드)            │
  │  ├ image_cb    (PsSetLoadImageNotifyRoutineEx)                            │
  │  ├ minifilter  (FltRegisterFilter: create/write/delete/rename + 거부 훅)  │
  │  ├ registry_cb (CmRegisterCallbackEx: Run/Services/IFEO)                  │
  │  ├ wfp         (WFP 콜아웃: TCP/UDP + BLOCK/ISOLATE)                       │
  │  ├ ob_cb       (ObRegisterCallbacks: lsass 핸들 접근)                     │
  │  ├ ringbuffer  (공유 섹션 링버퍼 + 통지 이벤트 + 우선순위 드롭)           │
  │  └ comm_port   (FltCreateCommunicationPort)                               │
  │        │  이벤트 up (공유 메모리) / 명령 down (IOCTL 스타일 메시지)        │
  │        ▼                                                                  │
  │  collector → enrich → batcher → transport ──(HTTP+JSON/TLS)──▶ 서버       │
  │                                     │                                     │
  │                                 responder ◀── commands (poll)             │
  └──────────────────────────────────────────────────────────────────────────┘
```

파이프라인: `collector(드라이버 링버퍼 + ETW) → enrich(해시/서명/SID/GUID) →
batcher(JSON) → transport(WinHTTP, 스풀)`. 명령은 서버에서 poll 로 수신해 `responder`
가 실행하고, 격리/차단/드라이버 폴백 종료는 `comm_port` 로 드라이버에 전달한다.

---

## 2. 디렉터리 / 파일

### `agent/common/` — 공용(실제 구현)
- `raii.h/.cpp` — `UniqueHandle`/`UniqueFileHandle`/`UniqueServiceHandle`/`UniqueLocalMem`, `CriticalSection`, `ScopedLock`
- `logging.h/.cpp` — 스레드 안전 경량 로거
- `json_writer.h/.cpp` — 의존성 없는 JSON 직렬화기(이벤트 핫패스)
- `json_parser.h/.cpp` — 의존성 없는 JSON 파서(서버 응답)
- `contract.h/.cpp` — 서버 HTTP+JSON 계약 구조체 + 직렬화/역직렬화

### `agent/driver/` — 커널 드라이버 `PawDrv.sys`
- `event_format.h` — 커널/유저 공유 패킹 이벤트 레코드 + 링버퍼 헤더 + 명령 메시지
- `kernel_raii.h` — 커널 객체 RAII 가드(룩어사이드/알림/Cm/Ob/Flt 포트/스핀락)
- `ringbuffer.*` — 공유 섹션 링버퍼 + 우선순위 드롭 + 드롭 카운터
- `driver_entry.*` — DriverEntry/Unload, 등록 오케스트레이션, 공용 레코드 헬퍼
- `process_cb.*`, `thread_cb.*`, `image_cb.*`, `minifilter.*`, `registry_cb.*`, `wfp.*`, `ob_cb.*`, `comm_port.*`
- `PawDrv.vcxproj`, `PawDrv.inf`

### `agent/service/` — 유저모드 서비스 `PawSensor.exe`
- `main.cpp` — 서비스 진입점(SCM), 파이프라인 오케스트레이션
- `config.*` — 설정(레지스트리 오버라이드)
- `collector/` — `collector.*`(드라이버 링버퍼 수신 + 레코드→계약 변환), `etw_consumer.*`(ETW, 스캐폴드)
- `enrich/` — `enrich.*`(SHA-256/Authenticode/SID→이름/process_guid)
- `transport/` — `transport.h`(인터페이스), `http_transport.*`(WinHTTP), `spool.*`(디스크 순환)
- `responder/` — `responder.*`(명령 실행 + 드라이버 채널)
- `selfprotect/` — `selfprotect.*`(SCM 자동 재시작 + 변조 방지 스캐폴드)
- `localrules/` — `localrules.*`(오프라인 경량 룰 2종)
- `CMakeLists.txt`

### 실제 구현 vs 스캐폴드

| 영역 | 상태 |
|---|---|
| common 전체(RAII/로깅/JSON/contract) | **실제 구현** |
| 드라이버 등록/언로드/RAII/링버퍼 | **실제 구현** |
| process/thread/image/registry/minifilter/ob 콜백 이벤트 성형 | **실제 구현**(엣지케이스는 최소화) |
| WFP 수집 + BLOCK/ISOLATE | **실제 구현**(콜아웃 등록 + classify, GUID 는 예시값) |
| comm_port(이벤트 핸들 전달 + 명령 디스패치) | **실제 구현** |
| collector(링버퍼 매핑/소비/변환) | **실제 구현** |
| enrich(해시/서명/SID/GUID) | **실제 구현** |
| transport(WinHTTP + 스풀) | **실제 구현** |
| responder(KILL/DELETE/BLOCK/ISOLATE) | **실제 구현** / COLLECT_FILE 암호화·업로드는 **스캐폴드** |
| 명령 ed25519 서명 검증 | **스캐폴드**(벤더드 ed25519 필요) |
| ETW 소비기 | **스캐폴드**(provider GUID/세션 골격, 파싱 TODO) |
| selfprotect 변조 방지 | **스캐폴드**(자동 재시작만 실제) |

---

## 3. 서버 계약 ↔ 트랜스포트 매핑

트랜스포트는 `ITransport` 인터페이스 뒤에 있어 추후 gRPC/Protobuf 로 교체 가능하다.
M1 은 `HttpTransport`(WinHTTP + TLS) 구현이다.

| 서버 엔드포인트 | 트랜스포트 메서드 | 본문 생성/파싱 |
|---|---|---|
| `POST /v1/enroll` | `Enroll()` | `EnrollRequest::ToJson()` / `EnrollReply::FromJson()` |
| `POST /v1/events` | `SendEvents()` / `SendRawEvents()`(스풀 재전송) | `SerializeEventBatch(events, dropped)` |
| `POST /v1/heartbeat` | `SendHeartbeat()` | `Heartbeat::ToJson()` |
| `GET /v1/commands?host_id=` | `PollCommands()` | `ParseCommandList()` |
| `POST /v1/results` | `SendResult()` | `CommandResult::ToJson()` |

- `Event = {"common": EventCommon, "fields": {...}}` 는 `Event::WriteTo()` 가 생성한다.
  `EventCommon` 의 모든 snake_case 필드와 타입별 `fields`(network_connect→`dst_ip/dst_port/protocol`,
  process_access→`target_image/access`, registry_event→`registry_key/registry_value`,
  file_event→`file_path/file_operation` 등)를 계약대로 직렬화한다.
- 커널 레코드 → 계약 Event 변환은 `Collector::TranslateRecord()`, 식별/해시/서명/GUID
  보강은 `Enricher::Enrich()` 가 수행한다.
- `Authorization: Bearer <agent_token>` 헤더는 enroll 이후 모든 요청에 자동 부착된다.

---

## 4. 빌드 순서

### (A) 드라이버 — VS 2026 + WDK, MSBuild
```bat
rem 반드시 64비트 MSBuild(amd64) 를 쓴다. 32비트 MSBuild 는 INF 검증 DLL(x86\InfVerif.dll) 이 없어 실패한다.
"C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\amd64\MSBuild.exe" ^
    agent\driver\PawDrv.vcxproj /p:Configuration=Release /p:Platform=x64
```
산출물(`agent\driver\x64\Release\PawDrv\`): `PawDrv.sys`(테스트 서명됨), `PawDrv.inf`, `pawdrv.cat`.

### (B) 서비스 — CMake + MSVC
```bat
rem VS 내장 CMake 사용 가능: "C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
cmake -S agent\service -B build\service -G "Visual Studio 18 2026" -A x64
cmake --build build\service --config Release
```
산출물: `build\service\Release\PawSensor.exe`. (vcpkg 불필요 — 전부 Windows SDK 기본 라이브러리)

### 빌드 설정상 주의점(둘 다 적용되어 있음)
- **`/utf-8` 필수.** 소스가 UTF-8(한국어 주석)인데 MSVC 기본 코드페이지(949)로 읽으면 한국어 주석으로
  끝나는 줄의 **다음 줄이 통째로 주석에 흡수**되어(C4819) 수백 개의 "선언되지 않은 식별자" 오류가 난다.
  `PawDrv.vcxproj` 의 `AdditionalOptions`, `CMakeLists.txt` 의 `add_compile_options` 에 들어 있다.
- 드라이버 `PreprocessorDefinitions` 에 `NDIS630=1`(fwpsk.h 가 포함하는 ndis.h 버전 선언). `_KERNEL_MODE` 는
  툴셋이 예약·정의하므로 직접 정의하지 않는다(C4117).
- `DriverSign/FileDigestAlgorithm=sha256`(signtool `/fd`), `FilesToPackage=$(TargetPath)`(inf2cat 패키지에 .sys 포함).

---

## 5. 테스트 서명 & 설치 (개발)

```bat
rem 1) 테스트 서명 모드 활성화(재부팅 필요)
bcdedit /set testsigning on

rem 2) 개발용 인증서로 드라이버 서명
makecert -r -pe -ss PrivateCertStore -n "CN=Pawprint-Test" PawTest.cer
signtool sign /v /s PrivateCertStore /n "Pawprint-Test" /fd sha256 agent\driver\PawDrv.sys

rem 3) 드라이버 설치(INF)
rundll32 setupapi.dll,InstallHinfSection DefaultInstall 132 .\agent\driver\PawDrv.inf
sc start PawDrv

rem 4) 서비스 설치
sc create PawSensor binPath= "C:\Program Files\Pawprint\PawSensor.exe" start= auto
sc start PawSensor
```

---

## 6. 서버 연결 설정

서비스는 `HKLM\SOFTWARE\Pawprint\Sensor` 레지스트리에서 설정을 읽는다(없으면 기본값).

| 값 이름 | 타입 | 설명 |
|---|---|---|
| `ServerBaseUrl` | REG_SZ | 예: `https://edr.example.com:8443` (기본 `http://127.0.0.1:8080`) |
| `EnrollToken` | REG_SZ | 최초 1회용 등록 토큰 |
| `ServerPublicKeyB64` | REG_SZ | 명령 ed25519 서명 검증용 공개키(base64) |

디버그 실행: `PawSensor.exe --console` (SCM 없이 포그라운드).
상태/로그: `C:\ProgramData\Pawprint\agent.state`, `C:\ProgramData\Pawprint\pawprint-sensor.log`,
스풀: `C:\ProgramData\Pawprint\spool\`(기본 상한 500MB).

---

## 7. 빌더가 설치해야 할 것

드라이버:
- **Windows Driver Kit(WDK)** + 매칭 **Windows SDK**, 또는 **EWDK**(단일 ISO) — 검증 환경: WDK 10.0.28000
- **Visual Studio 2026**(검증 환경, VS 2022 도 동일 구조) + "Desktop development with C++" + WDK VS 확장
- 라이브러리(WDK 제공): `fltMgr.lib`, `fwpkclnt.lib`, `ndis.lib`, `wdmsec.lib`,
  `ntstrsafe.lib`, `ntoskrnl.lib`, `hal.lib`, `uuid.lib`
- 서명: `makecert`/`signtool`(SDK), 테스트 서명(`bcdedit /set testsigning on`)

서비스:
- **CMake ≥ 3.20**(VS 내장 CMake 로 충분) + **MSVC(VS 2026/2022)** (또는 MSVC 개발자 프롬프트 + `cl`)
- 링크 라이브러리(전부 Windows SDK 기본, **vcpkg 불필요**):
  `winhttp`, `bcrypt`, `crypt32`, `wintrust`, `fltlib`, `rpcrt4`, `advapi32`, `ole32`

선택(운영 빌드에서 필요):
- **ed25519 구현**(libsodium 또는 벤더드 ref10) — 명령 서명 검증(`responder::VerifySignature`)
- **tdh.lib** — ETW 이벤트 파싱 완성(`etw_consumer`)

---

## 8. 첫 빌드에서 수정된 것 / 배포 전 남은 것

첫 컴파일(2026-10-24)에서 드러나 고친 커널 C++ 특이점:
1. **커널 전역 객체 금지.** 커널에는 CRT(`atexit`)가 없어 생성자를 가진 전역 객체는 링크 실패(LNK2019)
   또는 `.CRT` 섹션 경고(LNK4210)를 낸다. `g_ctx` 는 정적 저장소 + `DriverEntry` 의 **배치 new** 로
   생성하고(소멸자는 호출하지 않고 `PawCommonCleanup` 이 멱등 해제), `SpinLock` 생성자는 `constexpr`
   (0 초기화 = `KeInitializeSpinLock`)로 바꿔 `g_denyList` 가 상수 초기화되게 했다.
   배치 `operator new/delete` 는 `kernel_raii.h` 에 직접 선언한다(커널엔 `<new>` 가 없음).
2. WDK 공개 헤더에 **없는** 심볼: `PCREATE_PROCESS_NOTIFY_ROUTINE_EX2`/`PCREATE_THREAD_NOTIFY_ROUTINE_EX`/
   `PLOAD_IMAGE_NOTIFY_ROUTINE_EX`(비-EX 타입이 정답), `PS_IMAGE_NOTIFY_CONETXT_IS_IMAGE_INFO_EX`(플래그 0 사용),
   `PROCESS_TERMINATE`/`PROCESS_VM_READ`/`PROCESS_QUERY_INFORMATION`(`driver_entry.h` 에 winnt 값으로 정의),
   `PsGetProcessSessionId`(ntoskrnl 이 export 하지만 선언이 없어 `process_cb.cpp` 에 프로토타입 직접 선언).
   레지스트리 콜백 enum 은 `RegNtPost*`(`RegNm*` 오타였음).
3. `fwpsk.h`/`fwpmk.h` 는 `#pragma warning(disable: 4201 4229)` 로 감싸서 포함한다(헤더 자체 경고).
4. INF 규칙 1323: 서비스 `AddReg` 값은 `HKR,"Parameters\..."` 하위에 둔다.

배포 전 남은 것:
1. WFP 콜아웃/서브레이어 **GUID 는 예시값** — 배포 전 고유 GUID 로 교체.
2. `PawDrv.inf` 의 altitude(미니필터 `385200`, Cm `389999`, Ob `389998`)는 개발용 —
   배포 시 Microsoft 할당 altitude 로 교체.
3. 명령 서명 검증은 스캐폴드 — ed25519 라이브러리 연결 전에는 공개키 미설정 시 통과(개발 전용).
4. 실제 설치(테스트 서명 모드)와 런타임 검증(콜백 수집 → 서비스 → 서버 전송) 미수행.

코딩 표준: C++17, 주석 한국어/식별자 영어, 클래스 PascalCase/변수 camelCase/상수
UPPER_SNAKE_CASE, RAII 전면 적용, raw owning pointer 금지(커널 예외는 `kernel_raii.h`
상단에 문서화), 전 함수 에러 처리 + 버퍼 크기 명시적 체크.
