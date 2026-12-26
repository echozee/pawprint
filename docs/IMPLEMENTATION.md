# Pawprint EDR 구현 정의서 (Client / Server)

- 문서 버전: 0.1 (초안)
- 작성일: 2026-10-24
- 선행 문서: [REQUIREMENTS.md](REQUIREMENTS.md), [LOG_SCHEMA.md](LOG_SCHEMA.md), [DEFAULT_RULES.md](DEFAULT_RULES.md)
- 전제: **서버는 Ubuntu(22.04 LTS 이상)에서 실행**, **센서는 Windows x64**. 양측은 Protobuf/gRPC(mTLS)로 통신.

> 이 문서는 구현 방식을 정의하고 **소스 트리를 제안**하는 단계다. 실제 코드/폴더 생성은 글로벌 지침에 따라 승인 후 진행한다.

---

## 1. 배포 토폴로지

```
   Windows 엔드포인트 (센서)                         Ubuntu 서버 (단일 노드 MVP → 수평 확장)
 ┌──────────────────────────┐                     ┌───────────────────────────────────────────────┐
 │ PawDrv.sys (커널)         │                     │  nginx (TLS 종단, 콘솔 정적 서빙, API 리버스프록시) │
 │   └ FltPort / IOCTL       │                     │        │                                        │
 │ PawSensor.exe (서비스)    │  gRPC / HTTP2       │  ┌─────▼─────┐   ┌──────────────┐               │
 │   - 수집/보강/스풀        │ ───── mTLS ───────▶ │  │ ingest-gw │──▶│ NATS JetStream│               │
 │   - 양방향 스트림         │ ◀──── 명령 ───────  │  └─────┬─────┘   └──────┬───────┘               │
 │   - 대응 실행             │                     │        │                │                        │
 └──────────────────────────┘                     │   ┌────▼────┐   ┌───────▼────────┐  ┌──────────┐ │
                                                   │   │ detector│   │   correlator   │  │ enricher │ │
                                                   │   └────┬────┘   └───────┬────────┘  └────┬─────┘ │
                                                   │        ▼                ▼                ▼       │
                                                   │   ClickHouse(이벤트)   PostgreSQL(위협/메타/감사) │
                                                   │        ▲                ▲                        │
                                                   │   ┌────┴──────┐   ┌─────┴──────┐   ┌───────────┐ │
                                                   │   │ api-server│◀─▶│ dispatcher │   │  MinIO    │ │
                                                   │   └────┬──────┘   └────────────┘   │(수집 파일) │ │
                                                   │        │ REST/gRPC-web + WebSocket └───────────┘ │
                                                   └────────┼────────────────────────────────────────┘
                                                            ▼
                                                   React 웹 콘솔 (프로토타입 prototype/server-ui.html 기반)
```

핵심 원칙: 센서는 Windows 전용이고 서버는 Ubuntu 전용이다. 두 플랫폼은 **Protobuf 계약**만 공유하며 gRPC로 연결하므로 OS가 달라도 문제없다. `.proto` 는 C++(센서)과 Go(서버) 양쪽 코드로 생성한다.

---

## 2. 기술 스택 결정

| 영역 | 선택 | 근거 / Ubuntu 비고 |
|---|---|---|
| 센서 커널 드라이버 | C++17, WDK (미니필터 + WFP + Ps/Ob/Cm 콜백) | REQUIREMENTS 준수. 핸들은 RAII 래퍼로 관리 |
| 센서 유저모드 서비스 | C++17, gRPC C++ (`grpc++`), Protobuf, SChannel(mTLS) | 단일 네이티브 바이너리, 낮은 오버헤드 |
| 서버 서비스 | **Go 1.22+** | gRPC/동시성/배포가 Ubuntu에서 가장 단순. 수집 핫패스가 병목이면 해당 서비스만 Rust로 교체 가능 |
| 메시지 큐 | **NATS JetStream** | Ubuntu 단일 바이너리, 경량, 영속 스트림. 대규모 시 Kafka/Redpanda로 교체 |
| 이벤트 저장소 | **ClickHouse** | 고속 수집·시계열·컬럼 집계. Ubuntu APT 설치 |
| 메타/트랜잭션 저장소 | **PostgreSQL 16** | 위협·호스트·룰·명령·감사·사용자 (ACID) |
| 상관 상태 저장소 | NATS KV 또는 Redis | 측면 이동 상관의 슬라이딩 윈도우 상태 |
| 수집 파일 보관 | **MinIO** (S3 호환) | Ubuntu 자체 호스팅, 암호화 객체 저장 |
| API | gRPC(내부) + REST/gRPC-web + WebSocket(콘솔) | 실시간 피드는 WebSocket |
| 웹 콘솔 | TypeScript, React, SVG/D3 자체 시각화 | 프로토타입 디자인·상호작용을 그대로 이식 |
| 룰 | Sigma 호환 + Pawprint DSL (YAML) | DEFAULT_RULES 룰팩을 그대로 로드 |
| 배포 | Docker Compose (MVP) → Kubernetes(확장) | 모든 서버 구성요소가 Ubuntu 컨테이너로 동작 |
| TLS/리버스프록시 | nginx (또는 Caddy) | 콘솔 서빙 + API 프록시 + 외부 TLS |

---

## 3. 소스 트리 구조 (제안 · 승인 대상)

모노레포. 승인 시 이 구조로 스캐폴딩한다.

```
Pawprint/
├─ proto/                     # 센서↔서버 공유 계약 (단일 진실 공급원)
│   ├─ event.proto            # 이벤트 (LOG_SCHEMA 매핑)
│   ├─ command.proto          # 대응 명령/결과
│   ├─ enroll.proto           # 센서 등록/인증
│   └─ agent.proto            # 양방향 스트림 서비스 정의
├─ agent/                     # Windows 센서 (C++17)
│   ├─ driver/                # PawDrv.sys (WDK 프로젝트)
│   │   ├─ process_cb.*       # PsSetCreateProcessNotifyRoutineEx2
│   │   ├─ thread_cb.*        # 원격 스레드
│   │   ├─ image_cb.*         # 이미지 로드
│   │   ├─ minifilter.*       # 파일 (FltRegisterFilter)
│   │   ├─ registry_cb.*      # CmRegisterCallbackEx
│   │   ├─ wfp.*              # 네트워크 콜아웃 + 차단
│   │   ├─ ob_cb.*            # ObRegisterCallbacks (LSASS 등)
│   │   ├─ comm_port.*        # FltCreateCommunicationPort (이벤트/명령)
│   │   └─ ringbuffer.*       # 공유 메모리 링버퍼 + 드롭 카운터
│   ├─ service/               # PawSensor.exe
│   │   ├─ collector/         # 드라이버 수신 + ETW 소비자
│   │   ├─ enrich/            # 해시/서명/SID→이름/GUID
│   │   ├─ transport/         # gRPC 클라이언트, mTLS, 스풀
│   │   ├─ responder/         # 명령 실행 (종료/수집/삭제/차단/격리)
│   │   ├─ selfprotect/       # 자기 보호
│   │   └─ localrules/        # 오프라인 경량 룰
│   └─ common/                # RAII 핸들 래퍼, proto 생성물(C++), 로깅
├─ server/                    # Ubuntu 서버 (Go)
│   ├─ cmd/{ingest,detector,correlator,enricher,api,dispatcher}/main.go
│   ├─ internal/
│   │   ├─ ingest/            # gRPC 수신, 검증, 큐 발행
│   │   ├─ detect/            # 룰 컴파일러 + 평가기 (Sigma/Pawprint)
│   │   ├─ chain/             # 행위 체인 상태 엔진
│   │   ├─ correlate/         # 다중 호스트 측면 이동 상관
│   │   ├─ store/             # clickhouse, postgres, minio 어댑터
│   │   ├─ threat/            # 탐지→위협 그룹핑, 위험 점수
│   │   ├─ response/          # 명령 서명, 상태 머신, 디스패치
│   │   └─ api/               # REST/gRPC-web, WebSocket, RBAC
│   └─ pkg/protogen/          # proto 생성물(Go)
├─ console/                   # React 웹 콘솔 (프로토타입 이식)
├─ rules/                     # 기본 룰팩 YAML (DEFAULT_RULES 구현)
├─ deploy/                    # docker-compose.yml, nginx, systemd, 마이그레이션
├─ prototype/                 # server-ui.html (현존)
└─ docs/                      # 현존 문서
```

---

## 4. 통신 계약 (Protobuf / gRPC)

센서가 NAT 뒤에 있어도 서버가 명령을 밀어넣을 수 있도록, **단일 양방향 스트림**으로 이벤트 업로드와 명령 하향을 같은 연결에서 처리한다.

### 4.1 서비스 정의 (`agent.proto`)

```proto
syntax = "proto3";
package pawprint.v1;

service AgentGateway {
  // 센서 → 서버: 이벤트/하트비트/명령결과/파일청크
  // 서버 → 센서: 명령/설정/ack
  rpc Connect(stream AgentMessage) returns (stream ServerMessage);
  // 최초 1회 등록 (등록 토큰 → 클라이언트 인증서 발급)
  rpc Enroll(EnrollRequest) returns (EnrollReply);
}

message AgentMessage {
  oneof body {
    EventBatch     events   = 1;
    Heartbeat      heartbeat= 2;
    CommandResult  result   = 3;
    FileChunk      file     = 4;   // COLLECT_FILE 업로드
  }
}
message ServerMessage {
  oneof body {
    Ack      ack     = 1;
    Command  command = 2;   // 승인된 대응 명령
    Config   config  = 3;   // 룰/수집수준 핫리로드
  }
}
```

### 4.2 이벤트 (`event.proto`) — LOG_SCHEMA 매핑

공통 필드는 `EventCommon` 하나로 두고, 유형별 상세는 `oneof payload` 로 분리한다. 필드명은 LOG_SCHEMA(OSSEM/ECS 정렬)를 따른다.

```proto
message EventBatch { repeated Event events = 1; uint32 dropped = 2; }

message Event {
  EventCommon common = 1;
  oneof payload {
    ProcessCreate    process_create    = 10;
    ProcessTerminate process_terminate = 11;
    ThreadCreate     thread_create     = 12;
    ImageLoad        image_load        = 13;
    FileEvent        file_event        = 14;
    RegistryEvent    registry_event    = 15;
    NetworkConnect   network_connect   = 16;
    DnsQuery         dns_query         = 17;
    ProcessAccess    process_access    = 18;   // LSASS 등
    NamedPipe        named_pipe        = 19;
    WmiActivity      wmi_activity       = 20;
    ScriptBlock      script_block      = 21;
    AuthLogon        auth_logon        = 22;   // logon type
    ServiceInstall   service_install   = 23;
    ScheduledTask    scheduled_task    = 24;
  }
}

message EventCommon {
  string event_id = 1; EventType event_type = 2; EventAction action = 3;
  int64 timestamp_utc = 4;                 // observed (ns)
  string host_id = 5; string hostname = 6; string sensor_version = 7;
  string process_guid = 8; uint32 pid = 9; uint32 ppid = 10;
  string parent_process_guid = 11;
  string image_path = 12; string command_line = 13;
  string user = 14; string user_sid = 15; IntegrityLevel integrity = 16;
  uint32 session_id = 17;
  SignatureStatus signature = 18; string sha256 = 19;
}
```

(네트워크/인증 등 측면 이동용 메시지는 `src_host/dst_host/dst_port/account/logon_type` 를 포함해 서버 상관 키로 쓴다. 상세 필드는 LOG_SCHEMA 3장을 그대로 proto 로 옮긴다.)

### 4.3 명령 (`command.proto`)

```proto
enum CommandType { CMD_UNSPECIFIED=0; KILL_PROCESS=1; COLLECT_FILE=2;
                   DELETE_FILE=3; BLOCK_NETWORK=4; ISOLATE_HOST=5; UNISOLATE_HOST=6; }
message Command {
  string command_id = 1; CommandType type = 2;
  map<string,string> args = 3;     // pid, path, ip, port ...
  bytes server_signature = 4;      // ed25519 서명 (명령 위조 방지)
  string issued_by = 5; int64 issued_at = 6;
}
message CommandResult {
  string command_id = 1; CommandState state = 2;  // ACKED/RUNNING/DONE/FAILED
  string message = 3; int64 completed_at = 4;
}
```

명령 상태 머신: `QUEUED(서버) → SENT → ACKED → RUNNING → DONE|FAILED`. 프로토타입의 상태 표시와 1:1 대응한다.

---

## 5. 클라이언트(센서) 구현

### 5.1 커널 드라이버 (`PawDrv.sys`)
- 수집: LOG_SCHEMA 3장의 이벤트를 각 콜백에서 생성한다. 프로세스/스레드/이미지/레지스트리는 알림 루틴, 파일은 미니필터, 네트워크는 WFP 콜아웃, 민감 핸들은 `ObRegisterCallbacks`.
- 드라이버→서비스: **공유 메모리 링버퍼 + 이벤트 신호**로 저지연 전달. 폭주 시 우선순위 기반 드롭(네트워크·파일 샘플링)하고 `dropped` 카운터를 배치에 실어 보고.
- 서비스→드라이버: `FltCreateCommunicationPort` 로 명령 수신(네트워크 차단 필터 추가/삭제, 격리 토글, 파일 Pre-Create 거부).
- RAII: 모든 커널 객체(룩어사이드, 핸들, 레지스트리 콜백 등록)는 생성/해제를 묶는 래퍼 클래스로 관리하여 언로드 누수를 막는다. (커널 영역은 raw pointer 금지 예외를 문서화)

### 5.2 유저모드 서비스 (`PawSensor.exe`)
- 파이프라인: `collector(드라이버+ETW) → enrich(해시/서명/SID→이름/GUID) → batcher(Protobuf+압축) → transport(gRPC 스트림)`.
- 보조 수집: ETW 로 PowerShell ScriptBlock, DNS-Client, WMI-Activity, AMSI (LOG_SCHEMA ScriptBlock/DnsQuery/WmiActivity).
- 전송: `AgentGateway.Connect` 양방향 스트림 상시 유지. 서버 미연결 시 로컬 스풀(기본 500MB 순환)에 적재 후 재전송.
- 대응 실행(`responder`): 프로세스 종료는 유저모드 `TerminateProcess` 우선·실패 시 드라이버 경유, 파일 수집은 AES-256 암호화 후 `FileChunk` 업로드(50MB 초과 분할), 삭제/차단/격리는 드라이버 명령.
- 보안: 모든 명령은 서버 ed25519 서명 검증 후 실행. 실행 이력 로컬 보관. 자기 보호로 종료·중지·변조 차단. 격리 중에도 서버 통신 경로는 유지.

### 5.3 빌드 / 서명
- 드라이버: EWDK + MSBuild. 개발은 테스트 서명, 배포는 EV/WHQL.
- 서비스: CMake 또는 MSBuild. `vcpkg` 로 grpc/protobuf 의존성.
- proto 생성: `protoc --cpp_out`(센서) 및 `protoc-gen-go`(서버)를 동일 `.proto` 에서.

---

## 6. 서버 구현 (Ubuntu)

### 6.1 서비스 구성 (Go)
각 서비스는 독립 바이너리(`server/cmd/*`)이며 MVP 에서는 Docker Compose 로 함께 뜬다.

| 서비스 | 역할 |
|---|---|
| `ingest-gw` | `AgentGateway` 구현. mTLS 종단, 이벤트 검증, NATS 발행, 명령 하향, 하트비트/파일 수신 |
| `detector` | 단일 호스트 룰/행위 체인 평가 → detection 생성 |
| `correlator` | 다중 호스트 측면 이동/계정/캠페인 상관 → server detection 생성 |
| `enricher` | TI/GeoIP/해시 평판 보강 |
| `api-server` | 콘솔용 REST/gRPC-web + WebSocket, RBAC, 감사 |
| `dispatcher` | 승인 명령 서명 → 해당 센서 스트림으로 전달, 상태 추적 |

### 6.2 데이터 파이프라인
`ingest-gw` → NATS JetStream 스트림 `events.*`(호스트/유형별 subject) → `detector`/`correlator`/`enricher` 가 구독. 원본은 `clickhouse-writer` 가 배치 삽입. 명령은 subject `cmd.<host_id>` 로 `dispatcher`→`ingest-gw`→센서.

### 6.3 저장소 스키마 (요약)

ClickHouse — 이벤트(대용량, 조회·집계):
```sql
CREATE TABLE events (
  timestamp DateTime64(9), host_id String, event_type LowCardinality(String),
  process_guid String, pid UInt32, ppid UInt32, parent_process_guid String,
  image_path String, command_line String, user String, integrity LowCardinality(String),
  sha256 String, signature LowCardinality(String),
  -- 유형별 필드는 Map 또는 전용 컬럼
  dst_ip String, dst_port UInt16, domain String, reg_key String, file_path String,
  logon_type UInt8, src_host String, raw JSON
) ENGINE = MergeTree
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (host_id, timestamp)
TTL toDateTime(timestamp) + INTERVAL 90 DAY;
-- 프로세스 트리 조회용 보조 인덱스
ALTER TABLE events ADD INDEX idx_pguid process_guid TYPE bloom_filter GRANULARITY 4;
```

PostgreSQL — 위협/메타/감사(트랜잭션):
```
hosts(host_id PK, hostname, ip, os, user, sensor_ver, last_seen, risk_score, isolated)
detections(detection_id PK, rule_id, severity, confidence, host_id, process_guid,
           attack_technique[], matched_event_ids[], threat_id FK, created_at)
threats(threat_id PK, title, severity, status, source{host|server}, host_id,
        campaign_id, conf, assignee, created_at)       -- status: new/triage/investigating/containment/closed
lateral_edges(edge_id PK, campaign_id, src_host, dst_host, technique, account, ts, blocked)
commands(command_id PK, type, args, host_id, threat_id, issued_by, state, created_at, done_at)
collected_files(file_id PK, host_id, path, sha256, size, minio_key, collected_at)
rules(rule_id PK, name, yaml, level, enabled, pack)
exceptions(id PK, rule_id, match_field, pattern)
users(id PK, email, role{viewer|analyst|admin}, mfa)
audit_log(id PK, actor, action, target, detail, ts)
```

### 6.4 탐지 엔진
- **룰 로드**: `rules/*.yaml`(DEFAULT_RULES 포맷)을 기동 시 로드하여 Go 매처로 컴파일. Sigma `detection/condition` 을 AST 로 파싱 → 이벤트 필드(LOG_SCHEMA)에 바인딩.
- **단일 이벤트 룰**: `detector` 가 스트림 이벤트마다 평가 → 매칭 시 `detection` 생성, ATT&CK 태그 부여, 예외(`exceptions`) 억제.
- **행위 체인**(`chain`): `process_guid`/부모 체인 단위 상태 머신. 예) Office→PowerShell→network→drop→execute 를 하나의 위협으로 묶음. 슬라이딩 윈도우 상태는 NATS KV/Redis.
- **상관**(`correlator`): 측면 이동은 호스트 A 아웃바운드(SMB/WMI/WinRM/RDP) ↔ 호스트 B 인바운드 수락+후속 프로세스 생성을 `(account, dst_host, dst_port, time_window)` 키로 조인. 동일 계정 단시간 다중 호스트 로그온, 동일 해시/C2 다중 호스트 → 캠페인. 결과를 `lateral_edges` 에 적재해 지형도로 노출.
- **위험 점수**: 호스트 risk_score = 활성 위협 심각도 가중합 + 시간 감쇠.

### 6.5 API & 실시간
- REST/gRPC-web: 위협 목록/상세, 프로세스 트리(ClickHouse `process_guid` 조회), 타임라인, IOC, 호스트, 룰, 헌팅 질의, 대응 승인.
- WebSocket: 실시간 탐지 피드, 명령 상태 변화, 위험 점수 갱신 → 콘솔 대시보드/히트맵/지형도 라이브 반영.
- 헌팅: 콘솔 DSL → ClickHouse SQL 변환, 다중 호스트/시간범위/그룹 필터, 결과에서 프로세스 트리로 이동.
- RBAC: viewer(조회) / analyst(승인) / admin. 모든 변경은 `audit_log`.

### 6.6 대응 오케스트레이터
콘솔 승인 → `api-server` 가 `commands` 에 `QUEUED` 기록 + 감사 → `dispatcher` 가 ed25519 서명 → `ingest-gw` 가 해당 센서 스트림으로 `Command` 전송 → 센서 `CommandResult` 로 `ACKED/RUNNING/DONE` 회신 → WebSocket 으로 콘솔 갱신. 격리/차단은 해제(UNISOLATE/차단 해제) 명령으로 되돌릴 수 있고, 수집 파일은 MinIO 에 저장 후 콘솔에서 다운로드.

---

## 7. 보안

| 항목 | 방식 |
|---|---|
| 전송 | 센서↔서버 mTLS (TLS 1.3). 서버 nginx 외부 TLS |
| 등록 | `Enroll` 1회용 토큰 → 클라이언트 인증서 발급, 자동 갱신 |
| 명령 무결성 | 서버 ed25519 서명, 센서가 공개키로 검증 후 실행 |
| 저장 | 수집 파일 AES-256, DB 디스크 암호화, 비밀은 서버 secrets |
| 접근 제어 | API RBAC 3단계, admin MFA, 전 행위 감사 |
| 격리 안전장치 | 호스트 격리 시 Pawprint 서버·DNS·DHCP·AD 허용 목록 유지 |

---

## 8. 배포 (Ubuntu)

- MVP: `deploy/docker-compose.yml` 로 전부 기동 — clickhouse, postgres, nats, minio, ingest-gw, detector, correlator, enricher, api-server, dispatcher, nginx.
- 포트(기본): 센서 gRPC `8443`(mTLS), 콘솔/API `443`(nginx), 내부 서비스는 컨테이너 네트워크 전용.
- 비컨테이너 운용 시 각 Go 서비스는 `systemd` 유닛, 데이터 스토어는 APT 설치.
- 확장: `ingest-gw`/`detector`/`correlator` 수평 복제, NATS 클러스터, ClickHouse 샤딩. 10,000 호스트까지 아키텍처 유지.
- 관측: Prometheus 메트릭 + 구조화 로그, 수집 ev/s·큐 적체·드롭률 대시보드.

---

## 9. End-to-End 데이터 플로우

1. **수집**: 커널 콜백 → 링버퍼 → 서비스 보강 → Protobuf 배치 → gRPC 스트림 → `ingest-gw` → NATS.
2. **탐지**: `detector`/`correlator` 가 구독·평가 → detection/threat 생성(PostgreSQL) + 원본(ClickHouse) → WebSocket 으로 콘솔 피드/히트맵/지형도 갱신.
3. **조사**: 콘솔이 `process_guid` 로 프로세스 트리·타임라인·IOC 조회(프로토타입 화면).
4. **대응**: analyst 승인 → 서명 명령 → 센서 실행 → 결과 회신 → 상태/감사 갱신.

---

## 10. 개발 로드맵 (REQUIREMENTS 마일스톤 매핑)

| 단계 | 구현 범위 | 산출물 |
|---|---|---|
| M1 | `proto/` 확정, 센서 드라이버+서비스 수집, `ingest-gw`+ClickHouse 적재 | 이벤트가 서버에 쌓임 |
| M2 | `detector`(단일 룰), `api-server`+콘솔 위협 상세(프로세스 트리) | 탐지→조사 폐루프 |
| M3 | `dispatcher`+센서 `responder` 4종 대응 + 승인/감사 | 대응 폐루프 |
| M4 | 헌팅(DSL→ClickHouse), 대시보드/히트맵 완성 | 분석 기능 |
| M5 | `correlator`(측면 이동) + 지형도(2D/3D) + 재생 | 서버 상관 |
| M6 | 자기 보호, 성능 튜닝, 서명/배포 자동화 | v1.0 |

---

## 11. 결정·미결 사항

1. 서버 언어: **Go** 로 확정(권고). 수집 핫패스 병목 확인 시 `ingest-gw` 만 Rust 재작성.
2. 큐: MVP **NATS JetStream**, 대규모 전환 기준(지속 ev/s, 보존량)을 M4 에서 측정해 Kafka/Redpanda 판단.
3. 상관 상태 저장소: NATS KV vs Redis — 측면 이동 윈도우 규모로 M5 에서 결정.
4. 콘솔 배포: nginx 정적 서빙(권고) vs api-server 임베드.
5. 센서 gRPC 라이브러리: `grpc++`(vcpkg) 확정 여부 — 드라이버 외 의존성 크기 검토.
