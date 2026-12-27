# Pawprint EDR

Windows 엔드포인트의 **행위**를 커널 수준에서 수집하고, 서버에서 단일/다중 호스트 탐지(측면 이동)를 수행하며, 시각화된 조사와 **승인 기반 대응**을 제공하는 EDR 플랫폼.

- 센서(Agent): Windows 커널 드라이버 + 유저모드 서비스 (C++17)
- 서버: Go (Windows 에서 개발, Ubuntu 에 배포)
- 콘솔: 단일 HTML 프로토타입 → React 이식 예정

## 저장소 구조
```
proto/      센서↔서버 Protobuf 계약 (gRPC 목표)
server/     Go 서버 (Windows 개발 / Ubuntu 배포)
  cmd/pawprint       올인원 개발·데모 바이너리 (ingest+api)
  cmd/ingest    수집 게이트웨이
  cmd/api       콘솔 API
  cmd/refagent  검증용 레퍼런스 에이전트 (Go)
  internal/     contract, store, detect, ingestsvc, apisvc
agent/      Windows 센서 (C++) — driver/ service/ common/
rules/      기본 탐지 룰팩 (Sigma/Pawprint YAML)
deploy/     docker-compose, nginx, Dockerfile (Ubuntu)
prototype/  server-ui.html (인터랙티브 콘솔 목업)
docs/       요구사항·로그 스키마·룰·구현 정의서
```

## 지금 바로 실행 (Windows, 개발)
전제: [Go 1.22+](https://go.dev/dl/) 설치. 서버는 **외부 의존성이 없어** Go 만 있으면 바로 실행된다.

```powershell
# 1) 올인원 서버 + 레퍼런스 에이전트 한 번에
powershell -ExecutionPolicy Bypass -File scripts\run-dev.ps1

# 또는 수동으로
cd server
go run ./cmd/pawprint -addr :8080 -console ..\prototype\server-ui.html   # 콘솔: http://localhost:8080/
# 다른 창에서
go run ./cmd/refagent -server http://localhost:8080 -host FIN-PC-012
```
호스트 3대에 걸친 침해 시나리오(악성 문서 → 자격 증명 탈취 → 측면 이동 → 랜섬웨어)를 통째로 재생하려면 `scripts\demo-scenario.ps1 -Server http://localhost:8080` 을 쓴다. 이벤트 36건으로 탐지 30건·위협 14건이 만들어진다(문서의 스크린샷이 이 상태다).

레퍼런스 에이전트가 "Office→PowerShell→드롭→LSASS" 샘플 체인을 업로드하면 서버 로그에 `[DETECTION]` 이 찍히고, `http://localhost:8080/api/detections` · `/api/threats` 로 확인된다. 콘솔에서 대응을 승인하면(또는 `POST /api/commands`) 에이전트 폴링 루프가 명령을 받아 실행 결과를 되돌린다.

## Ubuntu 배포
```powershell
# Windows 에서 Linux 바이너리 크로스 컴파일
powershell -ExecutionPolicy Bypass -File scripts\build-linux.ps1   # → dist\pawprint
```
또는 `deploy/` 의 Docker Compose 로 ClickHouse/PostgreSQL/NATS/MinIO/nginx 와 함께 기동한다. `deploy/README.md` 참고.

## 전송 계약 (M1 부트스트랩 → gRPC)
현재 센서↔서버는 `proto/` 와 동일 필드명의 **HTTP+JSON** 으로 통신한다(Go 표준 라이브러리만 사용, 즉시 실행 목적). 안정화 후 `proto/agent.proto` 의 gRPC 양방향 스트림으로 교체한다. 엔드포인트와 필드는 `server/internal/contract` 와 `docs/IMPLEMENTATION.md` 4장에 정의돼 있다.

## 문서
- [요구사항](docs/REQUIREMENTS.md) · [로그 스키마](docs/LOG_SCHEMA.md) · [기본 룰](docs/DEFAULT_RULES.md) · [구현 정의서](docs/IMPLEMENTATION.md) · [수집 정책·베이스라인](docs/COLLECTION_AND_BASELINE.md) · [자동 대응 설계](docs/AUTO_RESPONSE_DESIGN.md)

## 개발 상태
- 서버 MVP: 수집(HTTP+JSON), 내장 룰 탐지, 위협/호스트/명령 API, SSE 피드, 대응 승인→전송→결과 루프. ClickHouse/PostgreSQL/NATS/gRPC 는 설계만(교체 지점 표시).
- 센서: `agent/` 커널 드라이버(`PawDrv.sys`, 테스트 서명) + 유저모드 서비스(`PawSensor.exe`). VS 2026 + WDK 10.0.28000 로 빌드하고, **Windows 11 테스트 VM 에 설치본(NSIS)으로 배포해 런타임까지 검증**했다 — 드라이버 로드 → 이벤트 수집 → 로컬 룰 태깅 → 서버 탐지(발화~탐지 25ms) 경로가 실제로 동작한다. 로컬 룰 엔진 테스트 46/46 통과. 빌드 방법은 `agent/README.md` §4.
- 수집 등급제: VM 4일치 실측(63,387행 / 66MB)으로 T1~T3 등급과 억제 규칙을 튜닝해, 업로드 대상 외 컨텍스트 적재를 수백 배 줄였다(32분 37,597행 → 21분 47행). 근거는 `docs/COLLECTION_TIERS.md`.
