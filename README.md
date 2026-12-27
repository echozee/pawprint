# Pawprint EDR

Windows 엔드포인트의 **행위**를 커널 수준에서 수집하고, 서버에서 단일/다중 호스트 탐지(측면 이동)를 수행하며, 시각화된 조사와 **승인 기반 대응**을 제공하는 EDR 플랫폼.

![대시보드](docs/screenshots/dashboard.png)

- 센서(Agent): Windows 커널 드라이버 + 유저모드 서비스 (C++17)
- 서버: Go (Windows 에서 개발, Ubuntu 에 배포) — 외부 의존성 없이 표준 라이브러리만 사용
- 콘솔: 단일 HTML 프로토타입 → React 이식 예정
- 표준: 로그 스키마 OSSEM 기반, 탐지 룰 Sigma 호환, MITRE ATT&CK 태깅

---

## 빠른 시작

**필요한 것은 [Go 1.22+](https://go.dev/dl/) 하나.** 데이터베이스·브로커 없이 바로 뜬다. Windows 센서가 없어도 서버와 콘솔은 그대로 동작한다.

```powershell
git clone https://github.com/echozee/pawprint.git
cd pawprint
```

**1) 서버 + 콘솔 띄우기**

```powershell
cd server
go run ./cmd/pawprint -addr :8080 -rules ../rules -console ../prototype/server-ui.html
```

`룰 로드: 84개(활성 75개)` 가 찍히면 기동 성공. 브라우저에서 **http://localhost:8080** 을 연다.

**2) 다른 창에서 침해 시나리오 재생** (저장소 루트에서)

```powershell
.\scripts\demo-scenario.ps1 -Server http://localhost:8080
```

호스트 3대(FIN-PC-042 / FILESRV01 / DC01)에 걸친 침해 한 건을 시간 순서대로 넣는다 — 악성 문서 → 인코딩 PowerShell → C2 → LSASS 덤프 → 하이브 추출 → 원격 실행 → ADMIN$ 복사 → PsExec → 예약 작업 → 섀도 삭제 → 대량 암호화.

> **이벤트 36건 → 탐지 30건 · 위협 14건** 이 만들어진다. 아래 스크린샷이 전부 이 상태의 화면이다.

**한 번에 하려면** `powershell -ExecutionPolicy Bypass -File scripts\run-dev.ps1` — 서버를 띄우고 레퍼런스 에이전트(Go)로 샘플 공격 체인까지 올린다.

### 직접 확인해 볼 API

| 엔드포인트 | 내용 |
|---|---|
| `GET /api/threats` · `/api/detections` | 위협·탐지 목록 |
| `GET /api/hosts` | 호스트 현황(격리 상태 포함) |
| `GET /api/process-tree?host_id=…&guid=…` | 프로세스 계보(콘솔 트리의 원본) |
| `GET /api/activity` · `/api/rules` | 활동 타임라인 · 로드된 룰 |
| `GET /api/feed` | SSE 실시간 피드 |
| `POST /api/commands` | 대응 명령 발행(프로세스 종료·호스트 격리) |

---

## 웹 콘솔 (Dispatch)

헤더의 **데모 / 라이브** 토글로 하드코딩 샘플과 서버 실데이터를 오갈 수 있다. 라이브는 15초마다 자동 갱신된다.

### 대시보드

위협 발생 호스트, 활성 위협(심각도 분포), 센서 온라인 비율, 24시간 대응 실행을 한 줄로 보여 주고 — 아래에 24시간 탐지 추이, 측면 이동 지형도 미리보기, **MITRE ATT&CK 전술 분포**, 호스트 위험도 히트맵, 실시간 탐지 피드를 배치했다. 위 첫 화면이 대시보드다.

### 탐지·조사 (Detections)

![탐지 목록](docs/screenshots/detections.png)

여러 탐지를 **프로세스 흐름 단위로 묶은 "위협"** 목록. 심각도 칩(Critical~Low)과 상태·출처(서버 탐지 / 센서 로컬) 필터로 추리고, 각 행에 전술·기법과 탐지 시각이 붙는다. 한 건을 열면 조사 화면으로 들어간다.

### 위협 상세 — 프로세스 트리

![위협 상세](docs/screenshots/threat-detail.png)

알림 한 건에서 **프로세스 출처와 행위를 한 화면에서** 확인하는 것이 목표였다.

- **행위 그래프**: explorer → OUTLOOK → WINWORD → powershell → certutil → rundll32 계보를 시간축에 배치. 악성 판정 노드는 붉게 강조
- **노드 클릭**: 명령줄(인코딩 PowerShell 원문), 경로, 서명, 사용자, 발화한 룰 ID 가 그대로 펼쳐지고 **그 자리에서 프로세스 종료·호스트 격리**를 보낼 수 있다
- **봉쇄 및 조치**: 승인하면 명령이 센서 큐로 전송된다(승인 기반 — 자동 실행 아님)
- 오른쪽에 지표(IOC)와 ATT&CK 기법 ID, 아래에 타임라인

### 3D 아이소메트릭 보기

![3D 프로세스 트리](docs/screenshots/process-tree-3d.png)

같은 계보를 2D 타임라인 / 3D 아이소메트릭으로 토글한다. 노드가 많은 체인에서 깊이와 분기를 한눈에 보기 위한 뷰.

### 활동 타임라인

![활동](docs/screenshots/activity.png)

위협으로 올리지는 않지만 기록할 가치가 있는 행위를 **베이스라인 룰 6종**이 여기에 쌓는다(서비스 설치, 예약 작업 생성, RDP 로그온, 새 커널 드라이버 로드, 원격 스레드 생성, DNS 질의). 조사할 때 "그 직전·직후에 무슨 일이 있었나"를 보는 화면이다.

### 엔드포인트

![엔드포인트](docs/screenshots/endpoints.png)

센서 상태(온라인·저하·오프라인), 센서 버전, 위험 점수, 격리 여부. 여기서 바로 호스트를 격리하거나 해제한다.

### 대응 (Response)

![대응](docs/screenshots/response.png)

모든 대응 명령의 감사 로그. 분석가가 승인한 명령(`analyst`)과 **센서가 서버 왕복 없이 로컬에서 즉시 실행한 자동 대응**(`sensor-local`)이 같은 화면에 쌓여, 누가·언제·무엇을 했는지 한 줄로 남는다.

---

## 센서 (Windows 에이전트)

커널 드라이버 `PawDrv.sys`(미니필터 + WFP + 프로세스/스레드/이미지/레지스트리/Ob 콜백)와 유저모드 서비스 `PawSensor.exe` 로 이루어진다.

**빌드** — Visual Studio 2026 + WDK 커널 툴셋 + 테스트 서명 인증서가 필요하다. 절차는 [`agent/README.md`](agent/README.md) 4장.

```powershell
# 드라이버: MSBuild (x64/Release) → agent\driver\x64\Release\PawDrv\
# 서비스:   CMake + MSVC
```

**설치** — `installer/pawprint-sensor.nsi` 로 만든 NSIS 설치본이 드라이버 설치·테스트 서명 인증서 등록·서비스 등록을 한 번에 한다. 설치 중 **서버 베이스 URL 을 입력**받아 레지스트리에 기록한다(기본값 `http://127.0.0.1:8080`).

> 테스트 서명 드라이버라 대상 PC 에서 `bcdedit /set testsigning on` + 재부팅이 필요하다. **실 사용 PC 가 아니라 테스트 VM 에 설치할 것.** 새 드라이버 빌드는 `sc config PawDrv start= demand` 로 먼저 올려 검증한 뒤 `auto` 로 바꾼다.

---

## 개발용 VM 자동화 (선택)

`.claude/vm/` 에 테스트 VM 배포·설치·발화 테스트를 자동화한 PowerShell 모듈이 있다(WinRM + vmrun).

```powershell
Import-Module .\.claude\vm\PawVm.psm1 -Force
Initialize-PawVmConfig          # 첫 실행: VM 주소·경로를 물어보고 설정 파일을 만든다
.\.claude\vm\Deploy-Sensor.ps1  # 설치본 전송 → 설치 → 드라이버·서비스 검증
.\.claude\vm\Test-Sensor.ps1    # 게스트에서 발화 명령 실행 → 서버 탐지까지 대조
```

**IP·VMX 경로처럼 PC 마다 다른 값은 저장소에 두지 않는다.** 형식은 [`vm-config.example.psd1`](.claude/vm/vm-config.example.psd1) 에만 있고, 실제 설정(`vm-config.psd1`)은 위 `Initialize-PawVmConfig` 가 질문해서 만들며 무시 목록에 있다. 게스트 계정 비밀번호와 VM 암호화 암호는 설정 파일이 아니라 `setup-vm.cmd`(→ `Setup-VmAccess.ps1`)가 **DPAPI 로 저장소 밖에** 저장한다.

---

## Ubuntu 배포

```powershell
# Windows 에서 Linux 바이너리 크로스 컴파일
powershell -ExecutionPolicy Bypass -File scripts\build-linux.ps1   # → dist\pawprint
```

또는 `deploy/` 의 Docker Compose 로 ClickHouse/PostgreSQL/NATS/MinIO/nginx 와 함께 기동한다. [`deploy/README.md`](deploy/README.md) 참고.

## 전송 계약 (M1 부트스트랩 → gRPC)

현재 센서↔서버는 `proto/` 와 동일 필드명의 **HTTP+JSON** 으로 통신한다(Go 표준 라이브러리만 사용, 즉시 실행 목적). 안정화 후 `proto/agent.proto` 의 gRPC 양방향 스트림으로 교체한다. 엔드포인트와 필드는 `server/internal/contract` 와 `docs/IMPLEMENTATION.md` 4장에 정의돼 있다.

## 저장소 구조

```
proto/      센서↔서버 Protobuf 계약 (gRPC 목표)
server/     Go 서버 (Windows 개발 / Ubuntu 배포)
  cmd/pawprint  올인원 개발·데모 바이너리 (ingest+api)
  cmd/ingest    수집 게이트웨이
  cmd/api       콘솔 API
  cmd/refagent  검증용 레퍼런스 에이전트 (Go)
  internal/     contract, store, detect, rules, ingestsvc, apisvc
agent/      Windows 센서 (C++) — driver/ service/ common/
rules/      기본 탐지 룰팩 (Sigma/Pawprint YAML, 13파일 84룰)
deploy/     docker-compose, nginx, Dockerfile (Ubuntu)
installer/  NSIS 설치본 스크립트
scripts/    개발 실행·리눅스 빌드·데모 시나리오
prototype/  server-ui.html (콘솔 단일 파일)
docs/       요구사항·로그 스키마·룰·구현 정의서·스크린샷
```

## 문서

[요구사항](docs/REQUIREMENTS.md) · [로그 스키마](docs/LOG_SCHEMA.md) · [기본 룰](docs/DEFAULT_RULES.md) · [구현 정의서](docs/IMPLEMENTATION.md) · [수집 정책·베이스라인](docs/COLLECTION_AND_BASELINE.md) · [수집 등급제](docs/COLLECTION_TIERS.md) · [자동 대응 설계](docs/AUTO_RESPONSE_DESIGN.md)

## 개발 상태

- 서버 MVP: 수집(HTTP+JSON), 룰 탐지, 위협/호스트/명령 API, SSE 피드, 대응 승인→전송→결과 루프. ClickHouse/PostgreSQL/NATS/gRPC 는 설계만(교체 지점 표시).
- 센서: VS 2026 + WDK 10.0.28000 로 빌드하고, **Windows 11 테스트 VM 에 설치본(NSIS)으로 배포해 런타임까지 검증**했다 — 드라이버 로드 → 이벤트 수집 → 로컬 룰 태깅 → 서버 탐지(발화~탐지 25ms) 경로가 실제로 동작한다. 로컬 룰 엔진 테스트 46/46 통과.
- 수집 등급제: VM 4일치 실측(63,387행 / 66MB)으로 T1~T3 등급과 억제 규칙을 튜닝해, 업로드 대상 외 컨텍스트 적재를 수백 배 줄였다(32분 37,597행 → 21분 47행).
- 남은 것: ETW 컨슈머는 골격만(provider 파싱 TODO), WFP 는 검사 전용이라 네트워크 차단 미동작, 서버 저장소는 메모리, 명령 서명(ed25519) 미구현.
