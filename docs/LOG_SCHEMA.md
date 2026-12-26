# Pawprint 로그/이벤트 스키마 명세 (LOG_SCHEMA)

> Windows EDR 제품 "Pawprint" 센서(커널 드라이버 + 유저모드 서비스)가 수집하여 서버로 전송하는
> 행위 기반(behavioral) 이벤트와 탐지 결과의 표준 스키마를 정의한다.
> 본 문서는 OSSEM CDM을 1차 기준으로 하며, ECS 네이밍과 MITRE ATT&CK 데이터 컴포넌트에 매핑한다.
>
> - 상태: Draft v0.1
> - 최종 갱신: 2026-10-24
> - 적용 코딩 표준: 주석/산문 한국어, 필드명/식별자 English

---

## 1. 설계 원칙

Pawprint 이벤트 스키마는 다음 원칙을 따른다.

1. **OSSEM CDM 기반.** 모든 엔티티(process, file, network, registry, logon, dns, module, pipe, service, user, hash, event)의 필드 의미는 [OSSEM Common Data Model](https://github.com/OTRF/OSSEM-CDM)의 엔티티 스키마를 1차 기준으로 삼는다. 필드명은 Pawprint 내부에서 `snake_case`로 평탄화(flatten)하되, 각 필드는 원본 OSSEM 엔티티/속성으로 역추적 가능해야 한다. (예: OSSEM `process.Guid` → Pawprint `process_guid`)
2. **ECS 네이밍 참고.** 상호운용성과 SIEM 연동을 위해 Elastic Common Schema(ECS)의 도트 네이밍(`process.command_line`, `source.ip`, `event.action`)과 의미를 참고한다. Pawprint 저장 포맷은 평탄화된 `snake_case`를 쓰되, 서버/엑스포트 레이어에서 ECS 도트 표기로 1:1 변환 가능하도록 설계한다.
3. **OS 중립적 확장 가능.** 공통 필드(Common Data Model)는 OS에 종속되지 않는다. Windows 고유 개념(SID, integrity level, logon type, registry hive 등)은 전용 필드로 분리하여, 추후 Linux/macOS 센서가 추가되어도 공통 필드와 상위 상관(correlation) 로직을 재사용한다.
4. **ATT&CK data component 매핑.** 모든 이벤트 유형은 [MITRE ATT&CK 데이터 소스/컴포넌트](https://attack.mitre.org/datasources/)에 매핑되어, 탐지 규칙이 "어떤 data component를 소비하는가"로 커버리지를 측정할 수 있게 한다.
5. **상관(correlation) 우선.** `process_guid`(크로스 시스템 고유 ID), `logon_id`, `@timestamp`, host 식별자는 모든 이벤트의 1급 시민이다. 서버는 PID 재사용에 의존하지 않고 `process_guid`로 프로세스 계보(parent/grandparent)를 복원한다.
6. **스키마 버전 명시.** 모든 레코드는 `schema_version`을 포함하여 센서/서버 간 하위 호환을 보장한다.

---

## 2. 공통 필드 (Common Data Model)

모든 Pawprint 이벤트 레코드가 공통으로 운반하는 필드. (OSSEM 엔티티: `event`, `device`, `process`, `user`, `hash`)

### 2.1 이벤트 메타데이터

| Field | Type | 설명 | 예시 | OSSEM / ECS |
|---|---|---|---|---|
| `schema_version` | string | 레코드 스키마 버전 | `"0.1"` | `event.SchemaVersion` / — |
| `event_id` | uint32 | Pawprint 내부 이벤트 유형 번호(§5 enum) | `1` | `event.Id` / `event.code` |
| `event_type` | string | 이벤트 유형 enum 문자열 | `"ProcessCreate"` | `event.Type` / `event.category` |
| `event_action` | string | 구체 행위(소문자, ECS action 스타일) | `"process-created"` | `event.CategoryType` / `event.action` |
| `provider` | string | 이벤트 생성 센서 컴포넌트 | `"pawprint-kernel"` / `"pawprint-service"` | `event.Product` / `event.provider` |
| `record_uid` | string(UUID) | 레코드 고유 ID(서버 멱등성 키) | `"a1b2...9f"` | `event.Uid` / `event.id` |
| `@timestamp` | datetime(RFC3339, UTC) | 이벤트 발생 시각(가장 정확한 값) | `"2026-10-24T08:15:03.123Z"` | `event.Timestamp` / `@timestamp` |
| `observed_time` | datetime(UTC) | 센서가 관측/정규화한 시각 | `"2026-10-24T08:15:03.140Z"` | `event.RecordedTime` / `event.created` |
| `ingested_time` | datetime(UTC) | 서버 수집 파이프라인 적재 시각 | `"2026-10-24T08:15:04.900Z"` | `event.TimeIngested` / `event.ingested` |
| `severity` | string | 이벤트 중요도 enum(§5) | `"informational"` | `event.Severity` / `event.severity` |

### 2.2 Host 필드 (OSSEM `device`)

| Field | Type | 설명 | 예시 | OSSEM / ECS |
|---|---|---|---|---|
| `host_id` | string(UUID) | 에이전트 설치 시 발급되는 영구 호스트 ID | `"f0e1...22"` | `device.HostId` / `host.id` |
| `hostname` | string | 호스트 이름 | `"FIN-WS-07"` | `device.HostName` / `host.hostname` |
| `host_fqdn` | string | FQDN | `"fin-ws-07.corp.local"` | `device.DomainFqdn` / `host.name` |
| `os_name` | string | OS 이름 | `"Windows 11 Pro"` | `device.OsName` / `host.os.name` |
| `os_version` | string | OS 빌드/버전 | `"10.0.26200"` | `device.OsVersion` / `host.os.version` |
| `host_ip` | array<string> | 호스트 IP 목록 | `["10.1.2.7"]` | `device.IpAddress` / `host.ip` |
| `host_mac` | array<string> | MAC 주소 목록 | `["00-1a-..."]` | `mac.Address` / `host.mac` |
| `sensor_version` | string | Pawprint 센서 버전 | `"pawprint-sensor/1.4.2"` | `event.ProductVersion` / `agent.version` |

### 2.3 Actor / Process 필드 (OSSEM `process`, `user`, `hash`)

프로세스 계보(계보 복원은 `*_guid` 기반)를 포함한다.

| Field | Type | 설명 | 예시 | OSSEM / ECS |
|---|---|---|---|---|
| `process_guid` | string(GUID) | 프로세스 크로스 시스템 고유 ID(PID 재사용 무관) | `"{a1...}"` | `process.Guid` / `process.entity_id` |
| `pid` | uint32 | OS 할당 프로세스 ID | `4821` | `process.Id` / `process.pid` |
| `process_name` | string | 실행 이미지 베이스 이름 | `"powershell.exe"` | `process.Name` / `process.name` |
| `image_path` | string | 실행 이미지 전체 경로 | `"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"` | `process.Path`\* / `process.executable` |
| `command_line` | string | 실행 인자 전체 커맨드라인 | `"powershell -enc SQBFAFgA..."` | `process.CommandLine` / `process.command_line` |
| `current_directory` | string | 작업 디렉터리 | `"C:\\Users\\jeff"` | `process.CurrentDirectory` / `process.working_directory` |
| `integrity_level` | string | 무결성 레벨 | `"High"` | `process.IntegrityLevel` / `process.*` |
| `user_name` | string | 프로세스 소유 계정 | `"jeff"` | `user.Name` / `user.name` |
| `user_domain` | string | 계정 도메인/컴퓨터 | `"CORP"` | `user.Domain` / `user.domain` |
| `user_sid` | string | 계정 SID | `"S-1-5-21-...-1103"` | `user.Sid` / `user.id` |
| `logon_id` | string(hex) | 로그온 세션 ID(계정 상관 키) | `"0x3e7"` | `logon.Id` / — |
| `session_id` | uint32 | 터미널/윈도우 세션 ID | `1` | `user.SessionId` / — |
| `hash_sha256` | string | 이미지 SHA-256 | `"9f2c...e1"` | `hash.Sha256` / `process.hash.sha256` |
| `hash_sha1` | string | 이미지 SHA-1 | `"ab12...9"` | `hash.Sha1` / `process.hash.sha1` |
| `hash_md5` | string | 이미지 MD5 | `"d41d..."` | `hash.Md5` / `process.hash.md5` |
| `hash_imphash` | string | Import hash | `"205d...a"` | `hash.Imphash` / `process.pe.imphash` |
| `parent_process_guid` | string(GUID) | 부모 프로세스 GUID | `"{b2...}"` | `process.Guid`(parent) / `process.parent.entity_id` |
| `parent_pid` | uint32 | 부모 PID | `712` | — / `process.parent.pid` |
| `parent_image_path` | string | 부모 이미지 경로 | `"C:\\...\\explorer.exe"` | — / `process.parent.executable` |
| `parent_command_line` | string | 부모 커맨드라인 | `"C:\\Windows\\explorer.exe"` | — / `process.parent.command_line` |
| `grandparent_process_guid` | string(GUID) | 조부모 프로세스 GUID(계보 체인) | `"{c3...}"` | — / `process.*` |
| `grandparent_image_path` | string | 조부모 이미지 경로 | `"C:\\...\\services.exe"` | — / — |

\* OSSEM process 엔티티는 `Name`/`CommandLine`을 정의하며 전체 경로는 데이터 딕셔너리(Sysmon `Image`)에서 운반된다. Pawprint는 이를 `image_path`로 명시한다.

### 2.4 서명/무결성 필드 (OSSEM `module`, `hash`)

이미지/모듈/드라이버 서명 검증 결과를 운반한다.

| Field | Type | 설명 | 예시 | OSSEM / ECS |
|---|---|---|---|---|
| `signed` | bool | 디지털 서명 존재 여부 | `true` | `module.IsSigned` / `*.code_signature.exists` |
| `signature_subject` | string | 서명자(발급 대상) | `"Microsoft Windows"` | `module.Signature` / `*.code_signature.subject_name` |
| `signature_status` | string | 서명 검증 결과 enum(§5) | `"valid"` | `module.SignatureStatus` / `*.code_signature.status` |
| `is_trusted` | bool | 서명이 신뢰 체인상 유효한지 | `true` | — / `*.code_signature.trusted` |

---

## 3. 이벤트 유형별 스키마

각 유형은 **공통 필드(§2)를 포함**하며, 아래 표는 유형 고유 필드만 기술한다. 매핑 라인은 `Sysmon EID → OSSEM entity → ATT&CK data component` 순이다. 측면 이동(lateral movement) 상관에 쓰이는 필드는 "상관 키"로 표시한다.

### 3.1 ProcessCreate

> 매핑: **Sysmon EID 1** / OSSEM `process` + `hash` / ATT&CK **Process: Process Creation (DS0009)**, **Command: Command Execution (DS0017)**

공통 §2.3의 process/parent/grandparent 필드가 핵심이다. 추가 고유 필드 없음(모두 공통에 포함). 서버는 이 이벤트로 프로세스 트리를 구축한다.

| Field | Type | 설명 | 예시 |
|---|---|---|---|
| `file_version` | string | 이미지 파일 버전 | `"10.0.26200.1"` |
| `original_file_name` | string | PE 원본 파일명(리네임 탐지) | `"PowerShell.EXE"` |

### 3.2 ProcessTerminate

> 매핑: **Sysmon EID 5** / OSSEM `process` / ATT&CK **Process: Process Termination (DS0009)**

| Field | Type | 설명 | 예시 |
|---|---|---|---|
| `exit_code` | int32 | 프로세스 종료 코드(가용 시) | `0` |

고유 식별은 `process_guid` + `@timestamp`로 수행. 서버는 프로세스 수명(start~terminate)을 계산한다.

### 3.3 ThreadCreate (Remote Thread)

> 매핑: **Sysmon EID 8 (CreateRemoteThread)** / OSSEM `process` / ATT&CK **Process: OS API Execution (DS0009)** (T1055 Process Injection)

| Field | Type | 설명 | 예시 |
|---|---|---|---|
| `source_process_guid` | string(GUID) | 스레드를 주입한 프로세스 | `"{a1...}"` |
| `source_image_path` | string | 주입 프로세스 이미지 | `"C:\\...\\malware.exe"` |
| `target_process_guid` | string(GUID) | 스레드가 생성된 대상 프로세스 | `"{d9...}"` |
| `target_image_path` | string | 대상 프로세스 이미지 | `"C:\\...\\lsass.exe"` |
| `new_thread_id` | uint32 | 생성된 스레드 ID | `9120` |
| `start_address` | string(hex) | 스레드 시작 주소 | `"0x7ffb12340000"` |
| `start_module` | string | 시작 주소가 속한 모듈(추정) | `"ntdll.dll"` |
| `start_function` | string | 시작 함수(추정) | `"RtlUserThreadStart"` |

### 3.4 ImageLoad

> 매핑: **Sysmon EID 7** (드라이버는 **EID 6**) / OSSEM `module` + `hash` / ATT&CK **Module: Module Load (DS0011)**

| Field | Type | 설명 | 예시 |
|---|---|---|---|
| `module_path` | string | 로드된 모듈 전체 경로 | `"C:\\...\\amsi.dll"` |
| `module_name` | string | 모듈 베이스 이름 | `"amsi.dll"` |
| `module_sha256` | string | 모듈 SHA-256 | `"7c91...2"` |
| `signed` | bool | §2.4 | `true` |
| `signature_subject` | string | §2.4 | `"Microsoft Windows"` |
| `signature_status` | string | §2.4 enum | `"valid"` |

### 3.5 File: Create / Write / Delete / Rename

> 매핑: **Sysmon EID 11(FileCreate), 2(FileCreateTime), 23/26(FileDelete), 15(FileCreateStreamHash)** / OSSEM `file` + `hash` / ATT&CK **File: File Creation / File Modification / File Deletion / File Metadata (DS0022)**

| Field | Type | 설명 | 예시 |
|---|---|---|---|
| `file_operation` | string | `create`/`write`/`delete`/`rename`/`timestomp` | `"create"` |
| `file_path` | string | 파일 전체 경로 | `"C:\\Users\\jeff\\AppData\\...\\a.exe"` |
| `file_name` | string | 파일명 | `"a.exe"` |
| `file_extension` | string | 확장자 | `"exe"` |
| `file_directory` | string | 상위 디렉터리 | `"C:\\Users\\jeff\\AppData\\Local\\Temp"` |
| `file_size` | uint64 | 바이트 크기 | `73802` |
| `file_sha256` | string | 내용 해시(수집 정책에 따름) | `"af34...1"` |
| `old_file_path` | string | rename 전 경로 | `"C:\\...\\tmp.dat"` |
| `creation_time` | datetime | 파일 생성 시각(timestomp 탐지) | `"2026-10-24T08:00:00Z"` |
| `stream_name` | string | ADS/Zone.Identifier 스트림명 | `"Zone.Identifier"` |

ATT&CK 매핑은 `file_operation`에 따라 세분(create→File Creation, write→File Modification, delete→File Deletion, timestomp→File Metadata).

### 3.6 Registry: Key / Value

> 매핑: **Sysmon EID 12(Key create/delete), 13(Value set), 14(rename)** / OSSEM `registry` / ATT&CK **Windows Registry: Registry Key Creation / Modification / Deletion / Access (DS0024)**

| Field | Type | 설명 | 예시 |
|---|---|---|---|
| `registry_operation` | string | `create_key`/`delete_key`/`set_value`/`rename` | `"set_value"` |
| `registry_root_key` | string | 루트 키(HKLM/HKU 등) | `"HKLM"` |
| `registry_key_path` | string | 전체 키 경로 | `"HKLM\\...\\CurrentVersion\\Run"` |
| `registry_key_name` | string | 키 이름 | `"Run"` |
| `registry_value_name` | string | 값 이름 | `"Updater"` |
| `registry_value_type` | string | 값 타입 | `"REG_SZ"` |
| `registry_value_data` | string | 값 데이터(DWORD/QWORD/SZ) | `"C:\\...\\a.exe"` |

OSSEM `registry` 엔티티명: `RootKey`, `KeyPath`, `KeyName`, `ValueName`, `ValueType`, `ValueData`, `EventType`.

### 3.7 NetworkConnect (TCP/UDP)

> 매핑: **Sysmon EID 3** / OSSEM `network` + `source` + `destination` / ATT&CK **Network Traffic: Network Connection Creation / Network Traffic Flow (DS0029)**

| Field | Type | 설명 | 예시 | 상관 키 |
|---|---|---|---|---|
| `network_transport` | string | 전송 프로토콜(소문자) | `"tcp"` | |
| `network_direction` | string | `inbound`/`outbound` | `"outbound"` | |
| `network_community_id` | string | Community ID 해시(세션 피벗) | `"1:aB3...="` | ✔ |
| `source_ip` | string | 출발지 IP | `"10.1.2.7"` | ✔ |
| `source_port` | uint16 | 출발지 포트 | `51344` | ✔ |
| `source_hostname` | string | 출발지 호스트명 | `"FIN-WS-07"` | ✔ |
| `destination_ip` | string | 목적지 IP | `"10.1.9.20"` | ✔ |
| `destination_port` | uint16 | 목적지 포트 | `445` | ✔ |
| `destination_hostname` | string | 목적지 호스트명 | `"DC01"` | ✔ |
| `application_protocol` | string | L7 프로토콜(추정) | `"smb"` | |

**측면 이동 상관:** `source_ip`+`source_port`+`destination_ip`+`destination_port`+`network_community_id`+`@timestamp`+`user_name`으로 출발지/목적지 호스트의 이벤트를 결합한다. SMB(445)/WinRM(5985/5986)/RDP(3389) 목적지 포트가 핵심 신호.

### 3.8 DnsQuery

> 매핑: **Sysmon EID 22** / OSSEM `dns` / ATT&CK **Command: Command Execution** 보조, 네트워크 측면은 명시적 host-DNS data component 부재(§7 비고)

| Field | Type | 설명 | 예시 |
|---|---|---|---|
| `dns_query_name` | string | 질의 도메인 | `"evil.example.com"` |
| `dns_query_type` | string | 레코드 타입 | `"A"` |
| `dns_response_code` | string | 응답 코드명 | `"NOERROR"` |
| `dns_answers` | array<string> | 응답 IP/도메인 | `["203.0.113.9"]` |
| `dns_answer_ttl` | array<int> | 응답별 TTL | `[300]` |

OSSEM `dns` 엔티티: `QueryName`, `QueryType`, `ResponseCodeName`, `ResponseName`, `ResponseTtl`.

### 3.9 ProcessAccess / HandleAccess (예: LSASS)

> 매핑: **Sysmon EID 10 (ProcessAccess)** / OSSEM `process` / ATT&CK **Process: Process Access (DS0009)** (T1003 Credential Dumping)

| Field | Type | 설명 | 예시 | 상관 키 |
|---|---|---|---|---|
| `source_process_guid` | string(GUID) | 접근 주체 프로세스 | `"{a1...}"` | ✔ |
| `source_image_path` | string | 주체 이미지 | `"C:\\...\\rundll32.exe"` | |
| `target_process_guid` | string(GUID) | 접근 대상 프로세스 | `"{lsass...}"` | ✔ |
| `target_image_path` | string | 대상 이미지 | `"C:\\Windows\\System32\\lsass.exe"` | ✔ |
| `granted_access` | string(hex) | 요청/획득 접근 권한 마스크 | `"0x1410"` | ✔ |
| `call_trace` | string | 접근 호출 스택 | `"ntdll.dll+9c5...\|KERNELBASE.dll+..."` | |

`target_image_path`가 `lsass.exe`이고 `granted_access`에 `PROCESS_VM_READ`(0x10)+`PROCESS_QUERY_INFORMATION`(0x400)이 포함되면 자격증명 탈취 의심.

### 3.10 NamedPipe (Create / Connect)

> 매핑: **Sysmon EID 17(Pipe Created), 18(Pipe Connected)** / OSSEM `pipe` / ATT&CK **Named Pipe: Named Pipe Metadata (DS0023)**

| Field | Type | 설명 | 예시 | 상관 키 |
|---|---|---|---|---|
| `pipe_operation` | string | `create`/`connect` | `"create"` | |
| `pipe_name` | string | 파이프 이름 | `"\\\\.\\pipe\\psexecsvc"` | ✔ |
| `pipe_flags` | string | 서버/클라이언트, 메시지/바이트 모드 | `"server,message"` | |

`\\pipe\\psexecsvc`, `\\pipe\\atsvc`, `\\pipe\\svcctl` 등은 PsExec/원격 서비스 제어 기반 측면 이동 신호.

### 3.11 WmiActivity

> 매핑: **Sysmon EID 19(Filter), 20(Consumer), 21(ConsumerToFilter)** / OSSEM `event` / ATT&CK **WMI: WMI Creation (DS0005)** (T1546.003 Event Subscription)

| Field | Type | 설명 | 예시 |
|---|---|---|---|
| `wmi_operation` | string | `filter`/`consumer`/`binding` | `"consumer"` |
| `wmi_namespace` | string | WMI 네임스페이스 | `"root\\subscription"` |
| `wmi_filter_name` | string | 이벤트 필터 이름 | `"UpdaterFilter"` |
| `wmi_filter_query` | string | WQL 쿼리 | `"SELECT * FROM __InstanceModificationEvent ..."` |
| `wmi_consumer_name` | string | 컨슈머 이름 | `"UpdaterConsumer"` |
| `wmi_consumer_type` | string | 컨슈머 타입 | `"CommandLineEventConsumer"` |
| `wmi_destination` | string | 실행 대상(명령/스크립트) | `"powershell -enc ..."` |

### 3.12 ScriptBlock (PowerShell / AMSI)

> 매핑: Sysmon 직접 대응 없음(Windows PowerShell **EID 4104 ScriptBlockLogging**, AMSI 버퍼) / OSSEM `event` / ATT&CK **Script: Script Execution (DS0012)** (T1059)

| Field | Type | 설명 | 예시 |
|---|---|---|---|
| `script_engine` | string | `powershell`/`vbscript`/`jscript`/`wsh` | `"powershell"` |
| `script_block_id` | string(GUID) | 스크립트 블록 ID(조각 재조립) | `"{e1...}"` |
| `script_block_text` | string | 디코드된 스크립트 본문 | `"IEX (New-Object Net.WebClient)..."` |
| `amsi_content_name` | string | AMSI가 검사한 콘텐츠명 | `"PowerShell"` |
| `amsi_result` | string | AMSI 판정 | `"detected"` / `"clean"` |
| `script_fragment_index` | int | 조각 인덱스 | `1` |
| `script_fragment_total` | int | 전체 조각 수 | `3` |

### 3.13 AuthenticationLogon (logon type 포함)

> 매핑: **Windows Security EID 4624(성공), 4625(실패), 4648(명시적 자격증명), 4672(특권 로그온)** / OSSEM `logon` + `user` / ATT&CK **Logon Session: Logon Session Creation / Logon Session Metadata (DS0028)**

| Field | Type | 설명 | 예시 | 상관 키 |
|---|---|---|---|---|
| `logon_result` | string | `success`/`failure` | `"success"` | |
| `win_event_id` | uint32 | 원본 Windows 보안 이벤트 ID | `4624` | |
| `logon_type` | int | 로그온 타입(§5 enum) | `3` | ✔ |
| `logon_id` | string(hex) | 로그온 세션 ID | `"0x9f3a1"` | ✔ |
| `auth_package` | string | 인증 패키지 | `"NTLM"` / `"Kerberos"` | ✔ |
| `target_user_name` | string | 로그온 대상 계정 | `"svc_backup"` | ✔ |
| `target_user_sid` | string | 대상 계정 SID | `"S-1-5-21-...-1144"` | ✔ |
| `target_domain` | string | 대상 도메인 | `"CORP"` | |
| `source_ip` | string | 로그온 출발지 IP | `"10.1.2.7"` | ✔ |
| `source_hostname` | string | 출발지 워크스테이션명 | `"FIN-WS-07"` | ✔ |
| `elevated_token` | bool | 관리자 특권 토큰(4672 연계) | `true` | |

OSSEM `logon`: `Type`, `Id`, `AuthenticationPackageName`, `ImpersonationLevel`, `ElevatedToken`.
**측면 이동 상관:** `logon_type=3`(Network) + `source_ip`/`source_hostname` + `target_user_name` + `@timestamp`로 원격 로그온의 출발지/목적지/계정을 결합. 4648(explicit credentials)은 출발지 호스트에서, 4624 type 3은 목적지 호스트에서 관측되어 양쪽을 체인으로 연결한다.

### 3.14 ServiceInstall

> 매핑: **Windows System EID 7045(서비스 설치)**, Security **EID 4697** / OSSEM `service` / ATT&CK **Service: Service Creation (DS0019)** (T1543.003)

| Field | Type | 설명 | 예시 | 상관 키 |
|---|---|---|---|---|
| `service_name` | string | 서비스 이름 | `"PSEXESVC"` | ✔ |
| `service_display_name` | string | 표시 이름 | `"PsExec Service"` | |
| `service_image_path` | string | 서비스 실행 경로(+인자) | `"C:\\Windows\\PSEXESVC.exe"` | ✔ |
| `service_type` | string | 서비스 종류 | `"user mode service"` | |
| `service_start_type` | string | 시작 방식 | `"demand start"` | |
| `service_account` | string | 실행 계정 | `"LocalSystem"` | ✔ |

OSSEM `service`: `Name`, `DisplayName`, `ImagePath`, `Type`, `StartType`, `AccountName`.
`PSEXESVC` 또는 임의 8자 서비스명 + 원격 로그온 상관 → PsExec 측면 이동.

### 3.15 ScheduledTask

> 매핑: **Windows Security EID 4698(생성), 4699(삭제), 4702(갱신)** / OSSEM `event` / ATT&CK **Scheduled Job: Scheduled Job Creation (DS0003)** (T1053.005)

| Field | Type | 설명 | 예시 |
|---|---|---|---|
| `task_name` | string | 작업 이름(경로 포함) | `"\\Microsoft\\Windows\\Updater"` |
| `task_action` | string | 실행 명령 | `"powershell.exe -enc ..."` |
| `task_trigger` | string | 트리거 조건 | `"logon"` / `"daily 09:00"` |
| `task_author` | string | 작성자 계정 | `"CORP\\admin"` |
| `task_run_as` | string | 실행 계정 | `"SYSTEM"` |
| `task_enabled` | bool | 활성 여부 | `true` |

---

## 4. 수집 우선순위 & 볼륨

| 이벤트 유형 | 우선순위 | 예상 볼륨 | 샘플링/스로틀링 가이드 |
|---|---|---|---|
| ProcessCreate | 필수 | high | 전수 수집. 중복 제거 금지(계보의 기반). |
| ProcessTerminate | 권장 | high | 전수 수집 또는 수명 계산용으로 ProcessCreate와 조인 후 요약. |
| ThreadCreate(remote) | 필수 | low | 전수 수집. 동일 src→tgt 반복은 1분 윈도우로 디듑. |
| ImageLoad | 선택 | very high | 기본 제외. 서명 안 됨/비정상 경로/민감 DLL(amsi, ntdll 언훅 등) 화이트리스트 기반 수집. |
| FileCreate/Write | 권장 | high | 민감 경로(Startup, Temp, %AppData%, 공유)·실행파일/스크립트 확장자 위주. 동일 경로 연속 write는 집계. |
| FileDelete | 권장 | med | 실행파일/스크립트/섀도카피 삭제 우선. |
| FileRename/Timestomp | 권장 | med | 전수 수집(저볼륨, timestomp는 고신호). |
| Registry Key/Value | 권장 | high | ASEP/Run/Services/정책 키 위주 필터. 노이즈 키 제외 리스트 운용. |
| NetworkConnect | 권장 | high | 목적지 포트/프로세스 기준 필터. 루프백·브로드캐스트 제외. 고볼륨 시 flow 집계(5-tuple+1분). |
| DnsQuery | 권장 | high | 캐시 히트 제외 옵션, 사내 도메인 화이트리스트, 희귀 도메인 우선. |
| ProcessAccess | 필수 | high | LSASS 등 민감 대상 + 의심 access mask로 강한 필터링(비필터 시 폭증). |
| NamedPipe | 권장 | med | 알려진 양성 파이프 제외, 원격 서비스 파이프 우선. |
| WmiActivity | 필수 | low | 전수 수집(저볼륨, 고신호, 지속성 벡터). |
| ScriptBlock | 필수 | med | 전수 수집. 조각은 서버에서 `script_block_id`로 재조립. |
| AuthenticationLogon | 필수 | high | type 3/9/10 및 4648/4672 우선. type 5(service)·반복 성공은 집계. |
| ServiceInstall | 필수 | low | 전수 수집. |
| ScheduledTask | 필수 | low | 전수 수집. |

원칙: **필수**는 샘플링 금지(탐지·포렌식 필수), **권장**은 경로/대상 기반 필터 후 전수, **선택**은 규칙 요구 시에만 활성화. 스로틀링은 레코드 드롭 대신 "집계(count/first/last)"를 우선한다.

---

## 5. 데이터 타입 & 직렬화

### 5.1 event_type enum

| value | name | Sysmon EID |
|---|---|---|
| 1 | ProcessCreate | 1 |
| 5 | ProcessTerminate | 5 |
| 8 | ThreadCreate | 8 |
| 7 | ImageLoad | 7 (driver=6) |
| 11 | FileCreate | 11 |
| 2 | FileTimestomp | 2 |
| 23 | FileDelete | 23/26 |
| 14 | FileRename | 14(reg)/파일은 센서 내부 |
| 12 | RegistryKey | 12 |
| 13 | RegistryValue | 13 |
| 3 | NetworkConnect | 3 |
| 22 | DnsQuery | 22 |
| 10 | ProcessAccess | 10 |
| 17 | NamedPipe | 17/18 |
| 19 | WmiActivity | 19/20/21 |
| 4104 | ScriptBlock | (PS 4104/AMSI) |
| 4624 | AuthenticationLogon | (Security) |
| 7045 | ServiceInstall | (System) |
| 4698 | ScheduledTask | (Security) |
| 25 | ProcessTampering | 25 |

### 5.2 severity enum

```
informational = 0   // 정상 행위 원시 이벤트
low           = 1
medium        = 2
high          = 3
critical      = 4
```

### 5.3 signature_status enum

OSSEM `module.SignatureStatus`와 Windows WinVerifyTrust 결과에 정렬.

```
unchecked      // 아직 검증 안 함(비동기 서명 검증 대기)
valid          // 서명 유효
expired        // 인증서 만료
revoked        // 인증서 폐기됨
unsigned       // 서명 없음
distrusted     // 신뢰되지 않는 서명자
error          // 검증 중 오류
```

### 5.4 logon_type enum (Windows 표준)

```
2  = Interactive           // 콘솔 로그온
3  = Network               // 네트워크(SMB/공유 등) ← 측면 이동 핵심
4  = Batch
5  = Service               // 서비스 계정
7  = Unlock
8  = NetworkCleartext
9  = NewCredentials         // runas /netonly, PtH 관련
10 = RemoteInteractive      // RDP ← 측면 이동 핵심
11 = CachedInteractive
```

### 5.5 Protobuf 직렬화

- 센서→서버 전송은 **Protocol Buffers(proto3)**로 직렬화하여 바이너리 크기와 파싱 비용을 최소화한다.
- 공통 필드는 `CommonEvent` 메시지로 정의하고, 유형별 페이로드는 `oneof payload { ProcessCreate ...; NetworkConnect ...; }`로 래핑한다.
- enum은 §5.1~§5.4를 proto `enum`으로 1:1 미러링하며, 미지의 값 수용을 위해 각 enum의 0번은 `*_UNSPECIFIED`로 예약한다.
- 필드 번호는 영구 고정(하위 호환). 신규 필드는 항상 새 tag 번호로 추가하고 기존 번호 재사용 금지.
- 시각 필드는 `google.protobuf.Timestamp`(UTC) 사용. 문자열 해시/경로는 UTF-8.
- 서버 저장/엑스포트 레이어에서 proto → JSON(ECS 도트 표기)으로 변환하여 SIEM 연동.

---

## 6. 룰 매칭 결과 표현 (Detection output schema)

탐지(규칙 매칭) 결과는 원시 이벤트와 **별도 레코드**(`Detection`)로 생성되어, 자신을 유발한 소스 이벤트들을 참조한다. OSSEM **DDM(Detection Data Model)**의 "탐지는 데이터 소스/이벤트에 대한 분석 결과"라는 모델을 따른다. 다수의 `Detection`은 `process_guid` 계보·host·시간 근접성으로 묶여 하나의 **Threat/Incident**로 집계된다.

### 6.1 Detection 필드

| Field | Type | 설명 | OSSEM DDM / ATT&CK |
|---|---|---|---|
| `detection_id` | string(UUID) | 탐지 레코드 고유 ID | `alert.Uid` |
| `rule_id` | string | 탐지 규칙 식별자 | `rule.Id` |
| `rule_name` | string | 규칙 이름 | `rule.Name` |
| `rule_version` | string | 규칙 버전 | `rule.Version` |
| `severity` | string | 심각도(§5.2) | `alert.Severity` |
| `confidence` | int(0-100) | 탐지 신뢰도 | `alert.Confidence` |
| `attack_tactic` | array<string> | ATT&CK 전술 ID | `threat.TacticId` |
| `attack_technique` | array<string> | ATT&CK 기술 ID(하위기술 포함) | `threat.TechniqueId` |
| `matched_event_ids` | array<string> | 유발 소스 이벤트 `record_uid` 목록 | `alert.*` |
| `host_id` | string | 탐지 발생 호스트 | `device.HostId` |
| `process_guid_chain` | array<GUID> | 관련 프로세스 계보(조상→자신) | `process.Guid` |
| `primary_process_guid` | string(GUID) | 핵심 주체 프로세스 | `process.Guid` |
| `status` | string | `new`/`investigating`/`resolved`/`false_positive` | `alert.Status` |
| `threat_id` | string(UUID) | 소속 Threat/Incident ID(그룹핑 키) | `threat.Id` |
| `detected_at` | datetime(UTC) | 탐지 시각 | `event.Timestamp` |
| `description` | string | 탐지 설명 | `rule.Description` |

### 6.2 그룹핑(Threat/Incident) 규칙

- 서버는 `host_id` + `process_guid_chain` 교집합 + 시간 윈도우(기본 1h)로 복수 `Detection`을 하나의 `threat_id`로 묶는다.
- `Threat` 레코드는 `threat_id`, 포함된 `detection_id[]`, 집계된 `attack_tactic[]`/`attack_technique[]`(킬체인 커버리지), 최고 `severity`, 최초/최종 시각, 영향 host/계정 목록을 가진다.

### 6.3 Detection 레코드 JSON 예시

```json
{
  "schema_version": "0.1",
  "detection_id": "d3f0a1b2-77c4-4e19-9a2b-5c1e8f0a9b33",
  "rule_id": "Pawprint-CRED-0007",
  "rule_name": "LSASS Memory Access by Unsigned Process",
  "rule_version": "3",
  "severity": "critical",
  "confidence": 92,
  "attack_tactic": ["TA0006"],
  "attack_technique": ["T1003.001"],
  "matched_event_ids": [
    "a1b2c3d4-0001-4aaa-bbbb-000000000001",
    "a1b2c3d4-0002-4aaa-bbbb-000000000002"
  ],
  "host_id": "f0e1d2c3-aaaa-bbbb-cccc-000000000022",
  "primary_process_guid": "{A1B2C3D4-1111-0000-0000-00000000ABCD}",
  "process_guid_chain": [
    "{C3D4E5F6-0000-services-exe}",
    "{B2C3D4E5-0000-cmd-exe}",
    "{A1B2C3D4-1111-0000-0000-00000000ABCD}"
  ],
  "status": "new",
  "threat_id": "7a9c0e11-2b3d-4f55-8a6b-1c2d3e4f5061",
  "detected_at": "2026-10-24T08:15:04.210Z",
  "description": "서명되지 않은 rundll32.exe가 lsass.exe에 PROCESS_VM_READ 권한으로 접근함 (자격증명 탈취 의심)."
}
```

---

## 7. 부록: ATT&CK data source → Pawprint event type 매핑

| ATT&CK Data Source | Data Component | Pawprint event_type | Sysmon EID | OSSEM entity |
|---|---|---|---|---|
| Process (DS0009) | Process Creation | ProcessCreate | 1 | process, hash |
| Process (DS0009) | Process Termination | ProcessTerminate | 5 | process |
| Process (DS0009) | Process Access | ProcessAccess | 10 | process |
| Process (DS0009) | OS API Execution | ThreadCreate | 8 | process |
| Process (DS0009) | Process Modification | ProcessTampering | 25 | process |
| Command (DS0017) | Command Execution | ProcessCreate, ScriptBlock | 1 | process |
| Module (DS0011) | Module Load | ImageLoad | 7 (6) | module, hash |
| File (DS0022) | File Creation | FileCreate | 11 | file, hash |
| File (DS0022) | File Modification | FileWrite, FileTimestomp | 2 | file |
| File (DS0022) | File Deletion | FileDelete | 23/26 | file |
| File (DS0022) | File Metadata | FileTimestomp, FileRename | 2 | file |
| Windows Registry (DS0024) | Registry Key Creation/Deletion | RegistryKey | 12 | registry |
| Windows Registry (DS0024) | Registry Key Modification | RegistryValue | 13 | registry |
| Network Traffic (DS0029) | Network Connection Creation | NetworkConnect | 3 | network, source, destination |
| Network Traffic (DS0029) | Network Traffic Flow | NetworkConnect(집계) | 3 | network |
| Named Pipe (DS0023) | Named Pipe Metadata | NamedPipe | 17/18 | pipe |
| WMI (DS0005) | WMI Creation | WmiActivity | 19/20/21 | event |
| Script (DS0012) | Script Execution | ScriptBlock | (PS 4104) | event |
| Logon Session (DS0028) | Logon Session Creation | AuthenticationLogon | (Sec 4624) | logon, user |
| Logon Session (DS0028) | Logon Session Metadata | AuthenticationLogon | (Sec 4672/4648) | logon, user |
| Service (DS0019) | Service Creation | ServiceInstall | (Sys 7045) | service |
| Service (DS0019) | Service Metadata | ServiceInstall | (Sec 4697) | service |
| Scheduled Job (DS0003) | Scheduled Job Creation | ScheduledTask | (Sec 4698) | event |
| Network Share (DS0033) | Network Share Access | AuthenticationLogon(연계) | (Sec 5140) | logon, network |
| Domain Name (DS0038) | Active DNS | DnsQuery\* | 22 | dns |

\* 비고: ATT&CK의 Domain Name 데이터 소스는 주로 외부 질의/등록 관점이며, **호스트 로컬 DNS 질의(Sysmon EID 22)에 정확히 대응하는 표준 data component는 없다.** Pawprint는 이를 보조 신호(C2 비컨 도메인 탐지)로 사용하고, 매핑은 근사치임을 명시한다.

---

## 참고 문헌

실제 사용·검증한 출처:

- OSSEM 프로젝트: <https://github.com/OTRF/OSSEM> , <https://ossemproject.com/>
- OSSEM Common Data Model 엔티티 스키마(검증에 사용한 YAML): <https://github.com/OTRF/OSSEM-CDM/tree/master/schemas/entities>
  - `process.yml`, `file.yml`, `network.yml`, `registry.yml`, `logon.yml`, `dns.yml`, `module.yml`, `event.yml`, `pipe.yml`, `user.yml`, `service.yml`, `hash.yml`
- Microsoft Sysmon(이벤트 ID 1~29 및 필드) 공식 문서: <https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon>
- MITRE ATT&CK Data Sources: <https://attack.mitre.org/datasources/>
- Elastic Common Schema(ECS) 필드 레퍼런스: <https://www.elastic.co/guide/en/ecs/current/index.html>
- Windows 측면 이동 이벤트 ID(4624/4648/4672/5140/7045/4698) 참고: <https://expel.com/blog/mdr-insights-tracking-lateral-movement-of-bad-actors-in-a-windows-environment-part-i/> , <https://www.splunk.com/en_us/blog/security/active-directory-lateral-movement-detection-threat-research-release-november-2021.html>
