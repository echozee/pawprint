# Pawprint 기본 탐지 룰 세트 (DEFAULT_RULES.md)

> Pawprint Windows EDR가 설치 직후(out-of-the-box) 활성화해야 하는 산업 표준 베이스라인 탐지 룰 세트 명세서.
> 커널 드라이버 + 유저모드 센서 → 서버(룰 기반 + 행위 체인 탐지) 파이프라인을 전제로 하며, 모든 탐지는 MITRE ATT&CK로 태깅되고 다중 호스트 상관(측면 이동)을 지원한다.
>
> 작성 규칙: 설명/제목은 한국어, 룰 로직·필드명·프로세스명·기법명은 English. 룰 포맷은 [Sigma](https://github.com/SigmaHQ/sigma) 호환.

---

## 1. 설계 원칙

### 1.1 Sigma 호환 포맷 채택 근거

- **커뮤니티 사실상 표준**: SigmaHQ는 수천 개의 검증된 Windows 탐지 룰(`process_creation`, `image_load`, `registry_event`, `network_connection`, `dns_query`, `file_event`, `pipe_created` 등 카테고리)을 보유한 공개 룰 표준이다. 동일한 `logsource`/`detection`/`condition` 모델을 채택하면 Pawprint 룰과 외부 룰을 상호 변환/수입할 수 있다.
- **이식성**: Elastic detection-rules, LOLBAS 기반 패턴을 Sigma 셀렉션 구조로 쉽게 매핑 가능하다.
- **가독성·리뷰 용이성**: `selection_* + condition` 구조는 탐지 엔지니어가 오탐을 분석하고 예외를 추가하기에 적합하다.
- **차이점**: Pawprint는 Sigma에 없는 `confidence`(신뢰도) 필드와 다중 호스트 상관을 위한 별도의 행위 체인 룰(`Pawprint-C-*`)을 확장한다.

### 1.2 심각도 4단계 + confidence

| 심각도 | 의미 | 예시 | 자동 대응 기본값 |
|---|---|---|---|
| **Critical** | 능동적 침해가 거의 확실, 즉시 조치 필요 | LSASS 덤프, DCSync, 랜섬웨어 대량 암호화 | 호스트 격리 후보 |
| **High** | 악성 가능성 높음, 우선 조사 | 인코딩 PowerShell, PsExec 측면 이동, UAC 우회 | 프로세스 차단 후보 |
| **Medium** | 의심스럽지만 정상 운영 가능 | LOLBin 다운로드, 정찰 명령 버스트 | 경보만 |
| **Low** | 상황 인지/헌팅용 컨텍스트 | 단일 정찰 명령, 드문 서명 바이너리 로드 | 상관 입력용 |

- `level`: 위 4단계 중 하나 (Sigma의 `level`을 4단계로 정규화).
- `confidence`: `high` / `medium` / `low` — 룰 로직이 **얼마나 특이적(specific)**인지를 나타낸다. 예: 고정 문자열 매칭은 `high`, 통계/빈도 기반은 `medium`. 서버는 `level × confidence`로 최종 알림 점수(risk score)를 산출한다.

### 1.3 오탐 억제(예외) 전략

1. **룰 내장 필터(`filter_*` 셀렉션)**: Sigma 방식으로 알려진 정상 행위를 `condition`에서 `and not 1 of filter_*`로 제외.
2. **전역 알로우리스트**: 코드서명 인증서(Publisher), 신뢰 경로(`C:\Program Files\...`), 승인된 관리 도구(SCCM, 백업 에이전트)를 조직 단위로 예외 처리.
3. **베이스라이닝**: 통계 기반 룰(beaconing, 정찰 버스트)은 학습 기간(기본 7일) 동안 호스트/계정별 정상 분포를 수집한 뒤 임계값을 적용.
4. **상관으로 승격**: 단일 이벤트 오탐이 많은 Low/Medium 룰은 차단하지 않고, 행위 체인(`Pawprint-C-*`)의 입력 신호로만 사용하여 다단계 일치 시에만 High/Critical로 승격.

### 1.4 ATT&CK 커버리지 목표

- **Enterprise 전술 12개 전부** 커버: Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact.
- 베이스라인 최소 목표: 각 전술당 **상위 빈출 기법 3개 이상**, Windows 엔드포인트 텔레메트리로 관측 가능한 기법 우선.
- 커버리지 가시화: 각 룰의 `tags`(`attack.*`)를 ATT&CK Navigator 레이어로 내보내 커버리지 히트맵 생성.

---

## 2. 룰 포맷 정의 (Pawprint Rule Schema)

Sigma를 기반으로 한 YAML-like 스키마. 필드 정의:

| 필드 | 필수 | 설명 |
|---|---|---|
| `id` | O | 안정적 룰 식별자 (`PAW-R-NNNN` / 행위체인 `Pawprint-C-NNNN`) |
| `name` | O | 사람이 읽는 룰 제목 |
| `description` | O | 무엇을 왜 탐지하는가 |
| `author` | O | 작성자/팀 |
| `status` | O | `stable` / `test` / `experimental` / `deprecated` |
| `level` | O | `critical` / `high` / `medium` / `low` |
| `confidence` | O | `high` / `medium` / `low` (로직 특이성) |
| `logsource` | O | `category`(process_creation, image_load, registry_event, network_connection, dns_query, file_event, pipe_created, security_event 등) + `product: windows` |
| `detection` | O | 하나 이상의 `selection_*`/`filter_*` + `condition` |
| `falsepositives` | O | 알려진 정상 발생 사례 |
| `tags` | O | `attack.<tactic>` + `attack.tNNNN[.NNN]` |
| `fields` | 권장 | 알림에 출력할 필드(조사용) |
| `references` | 권장 | 근거 URL |

### 2.1 룰 템플릿

```yaml
id: PAW-R-0000
name: 룰 제목 (한국어)
description: 이 룰이 탐지하는 행위와 근거 (한국어)
author: Pawprint Detection Engineering
status: stable            # stable | test | experimental | deprecated
level: high               # critical | high | medium | low
confidence: high          # high | medium | low
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\example.exe'
    CommandLine|contains:
      - 'suspicious-arg-1'
      - 'suspicious-arg-2'
  filter_legit:
    ParentImage|startswith: 'C:\Program Files\'
  condition: selection and not filter_legit
falsepositives:
  - 정상 관리 스크립트에서 동일 인자를 사용하는 경우
tags:
  - attack.execution
  - attack.t1059.001
fields:              # 알림에 출력할 조사 필드
  - Image
  - CommandLine
  - ParentImage
  - User
  - Hostname
references:
  - https://github.com/SigmaHQ/sigma
```

### 2.2 행위 체인(상관) 룰 확장 스키마

```yaml
id: Pawprint-C-0000
name: 상관 룰 제목
type: correlation          # Pawprint 확장: 다중 이벤트/다중 호스트
description: ...
level: critical
confidence: medium
trigger:                   # 순서가 있는/없는 구성 이벤트
  - ref: PAW-R-0001        # 기존 룰 id 또는 인라인 셀렉션
  - ref: PAW-R-0010
correlation_keys:          # 이벤트를 묶는 키
  - User
  - SrcHost
  - DstHost
  - DstPort
ordered: true              # 순서 강제 여부
timespan: 10m              # 시간 윈도우
condition: all of trigger within timespan grouped by correlation_keys
output:
  - 연결된 이벤트 타임라인, 관련 호스트/계정, 종합 risk score
tags:
  - attack.lateral-movement
  - attack.t1021.002
```

---

## 3. 기본 탐지 룰 카탈로그

> 전술별로 정리. 각 전술은 표로 전체 룰을 나열하고, 핵심 룰에는 전체 YAML 블록을 제공한다.
> 기법 ID는 attack.mitre.org 기준으로 검증했다(§7 참조).

### 3.1 Initial Access (TA0001)

| rule_id | name | ATT&CK | severity | data source | 탐지 로직(요약) | 대표 오탐 |
|---|---|---|---|---|---|---|
| PAW-R-0001 | Office 앱이 스크립트 인터프리터 생성 | T1566.001 / T1204.002 | High | process_creation | `winword/excel/powerpnt/outlook` → `cmd/powershell/wscript/cscript/mshta` | 매크로 기반 사내 업무 자동화 |
| PAW-R-0002 | Office 앱이 LOLBin 다운로더 생성 | T1204.002 | High | process_creation | Office 자식으로 `certutil/bitsadmin/mshta/curl` | 거의 없음 |
| PAW-R-0003 | 브라우저/메일 클라이언트가 다운로드 폴더에서 EXE 실행 | T1204.002 | Medium | process_creation | 부모 브라우저, 자식 Image가 `\Downloads\` + 최근 생성 | 정상 설치 프로그램 |
| PAW-R-0004 | 첨부파일 경로에서 HTA/JS/VBS 실행 | T1566.001 | High | process_creation | `mshta/wscript`가 `\Temp\`·`\INetCache\`의 스크립트 실행 | 거의 없음 |

```yaml
id: PAW-R-0001
name: Office 애플리케이션이 스크립트 인터프리터를 생성
description: Word/Excel/PowerPoint/Outlook 등 Office 프로세스가 명령 셸 또는 스크립트 인터프리터를 자식 프로세스로 생성하는 매크로 기반 초기 침투 패턴을 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith:
      - '\winword.exe'
      - '\excel.exe'
      - '\powerpnt.exe'
      - '\outlook.exe'
      - '\mspub.exe'
      - '\visio.exe'
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\wscript.exe'
      - '\cscript.exe'
      - '\mshta.exe'
      - '\regsvr32.exe'
      - '\rundll32.exe'
  condition: selection
falsepositives:
  - 매크로를 사용하는 사내 업무 자동화 문서(알로우리스트로 예외 처리)
tags:
  - attack.initial-access
  - attack.execution
  - attack.t1566.001
  - attack.t1204.002
  - attack.t1059
fields: [ParentImage, Image, CommandLine, User, Hostname]
references:
  - https://github.com/SigmaHQ/sigma/tree/master/rules/windows/process_creation
```

### 3.2 Execution (TA0002)

| rule_id | name | ATT&CK | severity | data source | 탐지 로직(요약) | 대표 오탐 |
|---|---|---|---|---|---|---|
| PAW-R-0010 | 인코딩 PowerShell 명령 | T1059.001 | High | process_creation | `powershell/pwsh` + `-enc`/base64 blob(`JAB`,`SQBFAFgA`...) | 일부 관리 도구 |
| PAW-R-0011 | PowerShell 다운로드 크래들 | T1059.001 | High | process_creation | `IEX`/`Invoke-Expression` + `Net.WebClient`/`DownloadString`/`-w hidden` | 배포 스크립트 |
| PAW-R-0012 | WScript/CScript가 Temp에서 실행 | T1059.005 / T1059.007 | Medium | process_creation | `wscript/cscript`가 `\Temp\`·`\Users\Public\`의 `.js/.vbs` 실행 | 설치 관리자 |
| PAW-R-0013 | mshta 원격 HTA 실행 | T1218.005 | High | process_creation | `mshta.exe` + `http`/`https`/`javascript:`/`vbscript:` | 거의 없음 |
| PAW-R-0014 | WMI를 통한 프로세스 생성 | T1047 | High | process_creation | 부모 `WmiPrvSE.exe` → `cmd/powershell` | 원격 관리(SCCM) |
| PAW-R-0015 | cmd 다단계 체이닝 원라이너 | T1059.003 | Low | process_creation | `cmd /c`에 `&`/`&&`/`|` 다수 + `powershell` 포함 | 배치 스크립트 |
| PAW-R-0016 | MSBuild 인라인 태스크 실행 | T1127.001 | Medium | process_creation | `msbuild.exe`가 비표준 경로 `.xml/.csproj` 실행 | 개발자 빌드 |
| PAW-R-0017 | Regsvr32 scrobj 원격 스크립트릿 | T1218.010 | High | process_creation | `regsvr32` + `/i:` + `http` + `scrobj.dll` | 거의 없음 |

```yaml
id: PAW-R-0010
name: 인코딩된 PowerShell 명령 실행
description: base64 인코딩 명령(-EncodedCommand)으로 실행되는 PowerShell을 탐지한다. 난독화된 페이로드 실행에 광범위하게 사용된다.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith: ['\powershell.exe', '\pwsh.exe']
    - OriginalFileName: ['PowerShell.EXE', 'pwsh.dll']
  selection_enc:
    CommandLine|contains: ' -e'        # -e, -en, -enc, -encodedcommand 포괄
  selection_b64:
    CommandLine|contains:
      - ' JAB'
      - ' SUVYI'
      - ' SQBFAFgA'
      - ' aQBlAHgA'
      - ' aWV4I'
      - ' IEX'
  filter_signed_admin:
    CommandLine|contains: ' -ExecutionPolicy remotesigned '
  condition: selection_img and (selection_enc and selection_b64) and not filter_signed_admin
falsepositives:
  - base64 인코딩 명령을 사용하는 일부 소프트웨어 배포/관리 도구
tags:
  - attack.execution
  - attack.t1059.001
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml
```

```yaml
id: PAW-R-0011
name: PowerShell 원격 다운로드 크래들
description: Net.WebClient/DownloadString/DownloadFile 또는 IWR을 통해 원격 페이로드를 메모리로 받아 실행(IEX)하는 PowerShell 다운로드 크래들을 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: ['\powershell.exe', '\pwsh.exe']
  selection_download:
    CommandLine|contains:
      - 'Net.WebClient'
      - 'DownloadString'
      - 'DownloadFile'
      - 'DownloadData'
      - 'Invoke-WebRequest'
      - 'iwr '
      - 'Start-BitsTransfer'
  selection_exec:
    CommandLine|contains:
      - 'IEX'
      - 'Invoke-Expression'
      - '| iex'
      - '-w hidden'
      - '-windowstyle hidden'
  condition: selection_img and selection_download and selection_exec
falsepositives:
  - Chocolatey/모듈 설치 등 정상 배포 스크립트(패키지 소스 알로우리스트)
tags:
  - attack.execution
  - attack.command-and-control
  - attack.t1059.001
  - attack.t1105
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://github.com/SigmaHQ/sigma/tree/master/rules/windows/process_creation
```

```yaml
id: PAW-R-0013
name: mshta.exe 원격/인라인 스크립트 실행
description: mshta.exe가 원격 URL 또는 인라인 javascript:/vbscript: 스크립트를 실행하는 LOLBin 남용을 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\mshta.exe'
  selection_remote:
    CommandLine|contains:
      - 'http://'
      - 'https://'
      - 'javascript:'
      - 'vbscript:'
      - '.hta'
  condition: selection_img and selection_remote
falsepositives:
  - 레거시 사내 HTA 애플리케이션(경로 알로우리스트)
tags:
  - attack.defense-evasion
  - attack.execution
  - attack.t1218.005
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://lolbas-project.github.io/lolbas/Binaries/Mshta/
```

```yaml
id: PAW-R-0014
name: WMI 공급자를 통한 프로세스 생성
description: WmiPrvSE.exe를 부모로 하는 셸/스크립트 인터프리터 생성을 탐지한다. 로컬/원격 WMI 실행(win32_process create) 남용을 포착한다.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: medium
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith: '\WmiPrvSE.exe'
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\wscript.exe'
      - '\cscript.exe'
      - '\mshta.exe'
      - '\rundll32.exe'
  filter_sccm:
    CommandLine|contains: 'CCM\'
  condition: selection and not filter_sccm
falsepositives:
  - SCCM/구성 관리 에이전트의 정상 WMI 실행
tags:
  - attack.execution
  - attack.lateral-movement
  - attack.t1047
fields: [ParentImage, Image, CommandLine, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1047/
```

```yaml
id: PAW-R-0017
name: Regsvr32 원격 스크립트릿 실행 (Squiblydoo)
description: regsvr32.exe가 /i: 옵션과 원격 URL, scrobj.dll을 사용해 스크립트릿(.sct)을 실행하는 애플리케이션 허용목록 우회를 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\regsvr32.exe'
  selection_remote:
    CommandLine|contains:
      - '/i:http'
      - '/i:ftp'
      - 'scrobj.dll'
  condition: selection_img and selection_remote
falsepositives:
  - 거의 없음
tags:
  - attack.defense-evasion
  - attack.t1218.010
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://lolbas-project.github.io/lolbas/Binaries/Regsvr32/
```

### 3.3 Persistence (TA0003)

| rule_id | name | ATT&CK | severity | data source | 탐지 로직(요약) | 대표 오탐 |
|---|---|---|---|---|---|---|
| PAW-R-0020 | Run/RunOnce 레지스트리 키 설정 | T1547.001 | Medium | registry_event | `...\CurrentVersion\Run`에 쓰기 + 값이 의심 경로 | 정상 설치/업데이트 |
| PAW-R-0021 | 스케줄 작업 생성 | T1053.005 | Medium | process_creation | `schtasks /create` + 의심 액션(`powershell`/Temp 경로) | 관리 자동화 |
| PAW-R-0022 | 신규 서비스 설치 (7045) | T1543.003 | High | security_event | Event ID 7045 + ImagePath가 Temp/비표준·인코딩 명령 | 소프트웨어 설치 |
| PAW-R-0023 | WMI 이벤트 구독 영속화 | T1546.003 | High | wmi_event | `__EventFilter`/`CommandLineEventConsumer` 바인딩 생성 | 거의 없음 |
| PAW-R-0024 | 시작 폴더에 실행 파일 투입 | T1547.001 | Medium | file_event | `\Startup\`에 `.exe/.lnk/.vbs/.js` 생성 | 정상 앱 바로가기 |
| PAW-R-0025 | 로컬 계정 생성 | T1136.001 | Medium | process_creation | `net user <name> <pw> /add` | IT 운영 |
| PAW-R-0026 | IFEO Debugger 설정 | T1546.012 | High | registry_event | `Image File Execution Options\*\Debugger` 쓰기 | 디버깅 도구 |
| PAW-R-0027 | 접근성 기능 하이재킹 | T1546.008 | High | file_event / registry_event | `sethc.exe`/`utilman.exe` 교체 또는 Debugger 지정 | 거의 없음 |
| PAW-R-0028 | Netsh 헬퍼 DLL 등록 | T1546.007 | Medium | process_creation | `netsh add helper <dll>` | 거의 없음 |
| PAW-R-0029 | BITS 작업 영속화 | T1197 | Medium | process_creation | `bitsadmin /SetNotifyCmdLine` 또는 장기 작업 | 소프트웨어 업데이트 |

```yaml
id: PAW-R-0020
name: Run/RunOnce 레지스트리 자동 실행 키 설정
description: HKLM/HKCU의 Run/RunOnce 키에 의심 경로(Temp, AppData, public) 또는 스크립트 인터프리터를 가리키는 값이 기록되는 자동 실행 영속화를 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: medium
confidence: medium
logsource:
  category: registry_event
  product: windows
detection:
  selection_key:
    TargetObject|contains:
      - '\Software\Microsoft\Windows\CurrentVersion\Run'
      - '\Software\Microsoft\Windows\CurrentVersion\RunOnce'
      - '\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders'
  selection_value:
    Details|contains:
      - '\AppData\'
      - '\Temp\'
      - '\Users\Public\'
      - 'powershell'
      - 'mshta'
      - 'rundll32'
      - 'cmd /c'
  filter_installer:
    Image|startswith: 'C:\Program Files\'
  condition: selection_key and selection_value and not filter_installer
falsepositives:
  - 정상 소프트웨어 설치/업데이트의 자동 실행 등록
tags:
  - attack.persistence
  - attack.t1547.001
fields: [TargetObject, Details, Image, User, Hostname]
references:
  - https://github.com/SigmaHQ/sigma/tree/master/rules/windows/registry/registry_set
```

```yaml
id: PAW-R-0021
name: 의심스러운 스케줄 작업 생성
description: schtasks.exe로 스크립트 인터프리터/비표준 경로를 실행하는 스케줄 작업을 생성하는 영속화를 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: medium
confidence: medium
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\schtasks.exe'
    CommandLine|contains: '/create'
  selection_susp:
    CommandLine|contains:
      - 'powershell'
      - 'pwsh'
      - 'mshta'
      - 'rundll32'
      - 'cmd /c'
      - '\AppData\'
      - '\Temp\'
      - '\Users\Public\'
  condition: selection_img and selection_susp
falsepositives:
  - IT 운영/소프트웨어 설치의 정상 작업 등록
tags:
  - attack.persistence
  - attack.execution
  - attack.t1053.005
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1053/005/
```

```yaml
id: PAW-R-0022
name: 의심스러운 신규 Windows 서비스 설치 (Event 7045)
description: 시스템 로그 이벤트 7045로 관측되는 신규 서비스 설치 중 ImagePath가 Temp/공용 경로이거나 인코딩 PowerShell/셸을 포함하는 경우를 탐지한다. PsExec/측면 이동/영속화 지표.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: medium
logsource:
  product: windows
  service: system
  category: security_event
detection:
  selection:
    EventID: 7045
  selection_susp:
    ImagePath|contains:
      - '\Temp\'
      - '\Users\Public\'
      - '\AppData\'
      - 'powershell'
      - '-enc'
      - 'cmd.exe /c'
      - 'rundll32'
      - '\\127.0.0.1\'
      - 'PSEXESVC'
  condition: selection and selection_susp
falsepositives:
  - 정상 소프트웨어/드라이버 설치
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.lateral-movement
  - attack.t1543.003
fields: [ServiceName, ImagePath, ServiceType, Hostname]
references:
  - https://github.com/SigmaHQ/sigma/tree/master/rules/windows/builtin/system
```

```yaml
id: PAW-R-0023
name: WMI 이벤트 구독 영속화
description: __EventFilter, CommandLineEventConsumer/ActiveScriptEventConsumer, FilterToConsumerBinding 생성을 통한 WMI 이벤트 구독 영속화를 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: high
logsource:
  product: windows
  category: wmi_event
detection:
  selection:
    EventID: [19, 20, 21]      # WMI-Activity: filter / consumer / binding 등록
  selection_consumer:
    Consumer|contains:
      - 'CommandLineEventConsumer'
      - 'ActiveScriptEventConsumer'
  condition: selection or selection_consumer
falsepositives:
  - 모니터링/관리 소프트웨어의 정상 WMI 구독(알로우리스트)
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1546.003
fields: [Operation, Consumer, Filter, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1546/003/
```

### 3.4 Privilege Escalation (TA0004)

| rule_id | name | ATT&CK | severity | data source | 탐지 로직(요약) | 대표 오탐 |
|---|---|---|---|---|---|---|
| PAW-R-0030 | UAC 우회 (fodhelper/eventvwr/sdclt) | T1548.002 | High | process_creation / registry_event | `fodhelper/eventvwr/computerdefaults`가 비정상 자식 생성, 관련 레지스트리 하이재킹 | 거의 없음 |
| PAW-R-0031 | 부모 PID 스푸핑/토큰 조작 | T1134 | Medium | process_creation | 자식-부모 관계 불일치(예: `services.exe`가 아닌데 SYSTEM 획득) | 일부 EDR/관리도구 |
| PAW-R-0032 | 명명 파이프 가장 | T1134.001 | High | pipe_created | 비정상 프로세스가 `\\.\pipe\` SYSTEM 가장 파이프 생성 | 거의 없음 |
| PAW-R-0033 | Potato/Printspoofer 권한 상승 | T1134 | High | pipe_created / process_creation | 서비스 계정→SYSTEM, 알려진 potato 파이프명 | 거의 없음 |

```yaml
id: PAW-R-0030
name: UAC 우회 (fodhelper / eventvwr / computerdefaults / sdclt)
description: 자동 상승(auto-elevate) 신뢰 바이너리를 이용한 UAC 우회를 탐지한다. 관련 레지스트리 하이재킹(HKCU ms-settings/mscfile/Folder 쉘 open 커맨드) 또는 해당 바이너리의 비정상 자식 프로세스를 포착한다.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_parent:
    ParentImage|endswith:
      - '\fodhelper.exe'
      - '\eventvwr.exe'
      - '\computerdefaults.exe'
      - '\sdclt.exe'
      - '\slui.exe'
  selection_child:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\mshta.exe'
      - '\rundll32.exe'
  condition: selection_parent and selection_child
falsepositives:
  - 거의 없음 (정상적으로 이들 바이너리는 셸을 생성하지 않음)
tags:
  - attack.privilege-escalation
  - attack.defense-evasion
  - attack.t1548.002
fields: [ParentImage, Image, CommandLine, User, IntegrityLevel, Hostname]
references:
  - https://attack.mitre.org/techniques/T1548/002/
```

### 3.5 Defense Evasion (TA0005)

| rule_id | name | ATT&CK | severity | data source | 탐지 로직(요약) | 대표 오탐 |
|---|---|---|---|---|---|---|
| PAW-R-0040 | Windows 이벤트 로그 삭제 | T1070.001 | High | process_creation / security_event | `wevtutil cl`, `Clear-EventLog`, Event 1102 | 거의 없음 |
| PAW-R-0041 | Defender/보안도구 무력화 | T1562.001 | High | process_creation / registry_event | `Set-MpPreference -Disable...`, `sc stop WinDefend`, DisableAntiSpyware 레지스트리 | IT 트러블슈팅 |
| PAW-R-0042 | rundll32 의심 실행 | T1218.011 | Medium | process_creation | `rundll32`가 URL/JS/비표준 DLL/ADS 실행, 인자 없는 rundll32 | 일부 정상 DLL |
| PAW-R-0043 | certutil 다운로드/디코드 | T1105 / T1140 | High | process_creation | `certutil -urlcache/-f/-decode/-encode` | 인증서 관리 작업 |
| PAW-R-0044 | 시스템 바이너리 마스커레이딩 | T1036.003 | Medium | process_creation | 알려진 시스템 바이너리명이 비표준 경로/오리지널파일명 불일치 | 포터블 앱 |
| PAW-R-0045 | 원격 스레드 인젝션 | T1055 | High | api_event | `CreateRemoteThread`/`QueueUserAPC`/`WriteProcessMemory`가 교차 프로세스 | 일부 보안/디버깅 도구 |
| PAW-R-0046 | bitsadmin 다운로드 | T1105 / T1197 | Medium | process_creation | `bitsadmin /transfer` + URL | 소프트웨어 업데이트 |
| PAW-R-0047 | msiexec 원격 패키지 설치 | T1218.007 | Medium | process_creation | `msiexec /i http...` | 일부 배포 |
| PAW-R-0048 | installutil 허용목록 우회 | T1218.004 | Medium | process_creation | `installutil`가 비표준 경로 .NET 바이너리 | 개발자 |
| PAW-R-0049 | cmstp INF 우회 | T1218.003 | Medium | process_creation | `cmstp /s` + 비표준 .inf | 거의 없음 |
| PAW-R-0051 | 타임스톰프(타임스탬프 조작) | T1070.006 | Medium | process_creation | `powershell` `.CreationTime=`/`timestomp` | 거의 없음 |
| PAW-R-0052 | 방화벽 비활성화 | T1562.004 | Medium | process_creation | `netsh advfirewall set ... state off` | IT 운영 |
| PAW-R-0053 | XSL 스크립트 처리 (wmic/msxsl) | T1220 | Medium | process_creation | `wmic ... /format:<xsl>`, `msxsl.exe` | 레거시 스크립트 |

```yaml
id: PAW-R-0040
name: Windows 이벤트 로그 삭제
description: wevtutil, PowerShell Clear-EventLog, 또는 WMI를 통한 이벤트 로그 삭제를 탐지한다. 흔적 제거(Indicator Removal) 지표. 보안 로그 삭제는 Event ID 1102로도 탐지.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_wevtutil:
    Image|endswith: '\wevtutil.exe'
    CommandLine|contains: [' cl ', ' clear-log', 'cl ']
  selection_ps:
    CommandLine|contains:
      - 'Clear-EventLog'
      - 'Remove-EventLog'
      - 'ClearEventLog'
      - 'wevtutil cl'
  condition: selection_wevtutil or selection_ps
falsepositives:
  - 거의 없음 (대량 로그 삭제는 정상 운영에서 드묾)
tags:
  - attack.defense-evasion
  - attack.t1070.001
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1070/001/
```

```yaml
id: PAW-R-0041
name: 보안 도구(Defender) 무력화 시도
description: Microsoft Defender의 실시간 보호/기능 비활성화, 서비스 중지, DisableAntiSpyware 레지스트리 설정 등 보안 도구 변조(Impair Defenses)를 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_ps:
    CommandLine|contains:
      - 'Set-MpPreference -DisableRealtimeMonitoring $true'
      - 'Set-MpPreference -DisableBehaviorMonitoring'
      - 'Set-MpPreference -DisableIOAVProtection'
      - 'Add-MpPreference -ExclusionPath'
      - 'Add-MpPreference -ExclusionProcess'
  selection_sc:
    CommandLine|contains:
      - 'sc stop WinDefend'
      - 'sc config WinDefend start= disabled'
      - 'Stop-Service WinDefend'
  selection_reg:
    CommandLine|contains:
      - 'DisableAntiSpyware'
      - 'DisableAntiVirus'
      - '\Windows Defender\Real-Time Protection'
  condition: 1 of selection_*
falsepositives:
  - 승인된 IT 트러블슈팅/EDR 전환 작업(변경 관리로 예외 처리)
tags:
  - attack.defense-evasion
  - attack.t1562.001
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1562/001/
```

```yaml
id: PAW-R-0042
name: rundll32.exe 의심 실행
description: rundll32.exe가 URL, javascript:, 비표준 경로 DLL, 또는 인자 없이(비정상) 실행되는 LOLBin 남용을 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: medium
confidence: medium
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\rundll32.exe'
  selection_susp:
    CommandLine|contains:
      - 'javascript:'
      - 'http://'
      - 'https://'
      - '.dll,#1'
      - 'mshtml'
      - 'url.dll,OpenURL'
      - 'shell32.dll,Control_RunDLL'
      - '\AppData\'
      - '\Temp\'
  selection_noarg:
    CommandLine|endswith: 'rundll32.exe'
  condition: selection_img and (selection_susp or selection_noarg)
falsepositives:
  - 정상 제어판/시스템 DLL 호출 (알로우리스트)
tags:
  - attack.defense-evasion
  - attack.t1218.011
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://lolbas-project.github.io/lolbas/Binaries/Rundll32/
```

```yaml
id: PAW-R-0043
name: certutil 다운로드/디코드 남용
description: certutil.exe가 -urlcache/-f로 원격 파일을 다운로드하거나 -decode/-encode로 페이로드를 디코딩하는 LOLBin 남용을 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\certutil.exe'
  selection_download:
    CommandLine|contains:
      - '-urlcache'
      - 'urlcache'
      - '-f http'
      - '-split'
  selection_decode:
    CommandLine|contains:
      - '-decode'
      - '-encode'
      - 'decodehex'
  condition: selection_img and (selection_download or selection_decode)
falsepositives:
  - 정상 인증서 관리/PKI 운영 작업
tags:
  - attack.command-and-control
  - attack.defense-evasion
  - attack.t1105
  - attack.t1140
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://lolbas-project.github.io/lolbas/Binaries/Certutil/
```

```yaml
id: PAW-R-0045
name: 원격 스레드 인젝션 (Process Injection)
description: 한 프로세스가 다른 프로세스에 메모리를 할당/기록하고 원격 스레드를 생성하는 코드 인젝션을 커널/유저모드 센서 API 텔레메트리로 탐지한다.
author: Pawprint Detection Engineering
status: test
level: high
confidence: medium
logsource:
  category: api_event
  product: windows
detection:
  selection:
    ApiCall:
      - 'CreateRemoteThread'
      - 'QueueUserAPC'
      - 'NtMapViewOfSection'
      - 'SetThreadContext'
    CrossProcess: true
  selection_mem:
    ApiCall: ['WriteProcessMemory', 'VirtualAllocEx']
    TargetMemoryProtect|contains: ['PAGE_EXECUTE_READWRITE', 'PAGE_EXECUTE']
  filter_known:
    SourceImage|startswith: ['C:\Program Files\', 'C:\Windows\System32\']
  condition: (selection or selection_mem) and not filter_known
falsepositives:
  - 일부 보안 제품/디버거/안티치트의 정당한 인젝션
tags:
  - attack.defense-evasion
  - attack.privilege-escalation
  - attack.t1055
fields: [SourceImage, TargetImage, ApiCall, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1055/
```

### 3.6 Credential Access (TA0006)

| rule_id | name | ATT&CK | severity | data source | 탐지 로직(요약) | 대표 오탐 |
|---|---|---|---|---|---|---|
| PAW-R-0060 | LSASS 메모리 덤프 (comsvcs MiniDump) | T1003.001 | Critical | process_creation | `rundll32 comsvcs.dll, MiniDump <pid> ...` | 거의 없음 |
| PAW-R-0061 | LSASS 프로세스 핸들 접근 | T1003.001 | Critical | api_event / security_event | 비신뢰 프로세스가 `lsass.exe`에 PROCESS_VM_READ 핸들, procdump | 백신/백업 |
| PAW-R-0062 | SAM/SYSTEM 레지스트리 하이브 저장 | T1003.002 | High | process_creation | `reg save hklm\sam`, `reg save hklm\system` | 거의 없음 |
| PAW-R-0063 | NTDS.dit 추출 | T1003.003 | Critical | process_creation | `ntdsutil ... ifm`, `vssadmin create shadow`+`ntds.dit` 복사 | DC 백업 작업 |
| PAW-R-0064 | DCSync | T1003.006 | Critical | security_event | 비정상 계정이 DRSUAPI 복제(Replicating Directory Changes) 요청 | DC/AD 커넥터 계정 |
| PAW-R-0065 | Kerberoasting | T1558.003 | High | security_event | Event 4769 RC4(0x17) TGS 요청 급증, 단일 계정 다수 SPN | 레거시 서비스 |
| PAW-R-0066 | 파일 내 자격증명 탐색 | T1552.001 | Low | process_creation | `findstr /si password`, `*.config`/`unattend.xml` grep | 관리 스크립트 |
| PAW-R-0067 | Pass-the-Hash 로그온 이상 | T1550.002 | High | security_event | Event 4624 Logon Type 9 + seclogo + NTLM | 일부 SSO |

```yaml
id: PAW-R-0060
name: comsvcs.dll MiniDump를 통한 LSASS 메모리 덤프
description: rundll32.exe가 comsvcs.dll의 MiniDump 익스포트를 호출해 lsass.exe 메모리를 덤프하는 자격증명 탈취를 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: critical
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains|all:
      - 'comsvcs'
      - 'MiniDump'
  selection_alt:
    CommandLine|contains:
      - 'comsvcs.dll, MiniDump'
      - 'comsvcs.dll MiniDump'
      - '#24'
  condition: selection or selection_alt
falsepositives:
  - 거의 없음
tags:
  - attack.credential-access
  - attack.t1003.001
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1003/001/
  - https://lolbas-project.github.io/lolbas/Libraries/Comsvcs/
```

```yaml
id: PAW-R-0061
name: LSASS 프로세스 핸들 접근 (자격증명 덤프)
description: 비신뢰 프로세스가 lsass.exe에 대해 읽기/덤프 권한(PROCESS_VM_READ, PROCESS_QUERY_INFORMATION) 핸들을 획득하는 행위를 탐지한다. Mimikatz/ProcDump/Task Manager 미니덤프 등 포괄. Sysmon Event 10 / 커널 센서 핸들 이벤트 기반.
author: Pawprint Detection Engineering
status: stable
level: critical
confidence: medium
logsource:
  category: api_event
  product: windows
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess|contains:
      - '0x1010'
      - '0x1410'
      - '0x1438'
      - '0x143a'
      - '0x1fffff'
  filter_trusted:
    SourceImage|startswith:
      - 'C:\Program Files\Windows Defender\'
      - 'C:\Program Files\'
    SourceImage|endswith:
      - '\MsMpEng.exe'
      - '\wininit.exe'
      - '\csrss.exe'
  condition: selection and not filter_trusted
falsepositives:
  - 백신/EDR, 백업 소프트웨어, 일부 모니터링 에이전트의 정상 접근(알로우리스트 필수)
tags:
  - attack.credential-access
  - attack.t1003.001
fields: [SourceImage, TargetImage, GrantedAccess, User, Hostname]
references:
  - https://github.com/SigmaHQ/sigma/tree/master/rules/windows/process_access
```

```yaml
id: PAW-R-0062
name: SAM/SYSTEM/SECURITY 레지스트리 하이브 저장
description: reg.exe save 또는 reg.exe export로 SAM/SYSTEM/SECURITY 하이브를 파일로 저장하는 로컬 자격증명 추출을 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\reg.exe'
    CommandLine|contains: [' save ', ' export ']
    CommandLine|contains:
      - 'hklm\sam'
      - 'hklm\system'
      - 'hklm\security'
      - 'HKLM\SAM'
  condition: selection
falsepositives:
  - 거의 없음 (정상 백업은 전용 도구 사용)
tags:
  - attack.credential-access
  - attack.t1003.002
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1003/002/
```

```yaml
id: PAW-R-0064
name: DCSync (디렉터리 복제 자격증명 추출)
description: 비 도메인 컨트롤러 계정/호스트가 DRSUAPI를 통해 디렉터리 복제(Replicating Directory Changes/All)를 요청하는 DCSync 공격을 탐지한다. Security Event 4662 + 복제 확장 권한 GUID.
author: Pawprint Detection Engineering
status: stable
level: critical
confidence: medium
logsource:
  product: windows
  service: security
  category: security_event
detection:
  selection:
    EventID: 4662
    Properties|contains:
      - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'   # DS-Replication-Get-Changes
      - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'   # DS-Replication-Get-Changes-All
      - '89e95b76-444d-4c62-991a-0facbeda640c'   # DS-Replication-Get-Changes-In-Filtered-Set
  filter_dc:
    SubjectUserName|endswith: '$'                 # 정상 DC 머신 계정
  condition: selection and not filter_dc
falsepositives:
  - 정상 DC 간 복제, AD 동기화 서비스 계정(Azure AD Connect 등) — 명시적 알로우리스트
tags:
  - attack.credential-access
  - attack.t1003.006
fields: [SubjectUserName, ObjectName, Properties, Hostname]
references:
  - https://attack.mitre.org/techniques/T1003/006/
```

```yaml
id: PAW-R-0065
name: Kerberoasting (SPN 티켓 대량 요청)
description: 단일 계정이 짧은 시간에 다수 SPN에 대해 RC4(0x17) 암호화 TGS 서비스 티켓을 요청하는 Kerberoasting을 탐지한다. Security Event 4769 기반.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: medium
logsource:
  product: windows
  service: security
  category: security_event
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: '0x17'      # RC4-HMAC
    TicketOptions: '0x40810000'
  filter:
    ServiceName|endswith: '$'
    TargetUserName: 'krbtgt'
  timeframe: 5m
  condition: selection and not filter | count(ServiceName) by TargetUserName > 10
falsepositives:
  - RC4를 요구하는 레거시 서비스, 취약점 스캐너
tags:
  - attack.credential-access
  - attack.t1558.003
fields: [TargetUserName, ServiceName, TicketEncryptionType, IpAddress, Hostname]
references:
  - https://attack.mitre.org/techniques/T1558/003/
```

### 3.7 Discovery (TA0007)

| rule_id | name | ATT&CK | severity | data source | 탐지 로직(요약) | 대표 오탐 |
|---|---|---|---|---|---|---|
| PAW-R-0070 | 정찰 명령 버스트 | T1082 / T1016 / T1033 / T1057 | Medium | process_creation | 짧은 시간 내 `whoami/net/ipconfig/systeminfo/tasklist` 다수 | 관리자 진단 |
| PAW-R-0071 | 도메인 그룹 탐색 | T1087.002 | Low | process_creation | `net group "Domain Admins" /domain`, `net group /domain` | IT 운영 |
| PAW-R-0072 | 원격 시스템 탐색 | T1018 | Low | process_creation | `net view`, `nltest /dclist`, `arp -a` | IT 운영 |
| PAW-R-0073 | 권한 그룹 탐색 | T1069 | Low | process_creation | `net localgroup administrators` | IT 운영 |
| PAW-R-0074 | 프로세스 탐색 | T1057 | Low | process_creation | `tasklist`, `Get-Process` | 일반 |
| PAW-R-0075 | 네트워크 연결 탐색 | T1049 | Low | process_creation | `netstat -ano` | 일반 |
| PAW-R-0076 | AD 대량 열거 (BloodHound/ADFind) | T1087 / T1018 | High | process_creation / ldap | `SharpHound`, `adfind -f`, 대량 LDAP 쿼리 | 보안 평가 |

```yaml
id: PAW-R-0070
name: 정찰 명령 버스트
description: 단일 호스트/계정에서 짧은 시간에 다수의 시스템/네트워크/계정 탐색 명령이 연속 실행되는 패턴을 탐지한다. 단일 명령은 Low지만 버스트는 Medium으로 승격.
author: Pawprint Detection Engineering
status: stable
level: medium
confidence: medium
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
      - '\whoami.exe'
      - '\net.exe'
      - '\net1.exe'
      - '\ipconfig.exe'
      - '\systeminfo.exe'
      - '\tasklist.exe'
      - '\nltest.exe'
      - '\arp.exe'
      - '\hostname.exe'
      - '\quser.exe'
  timeframe: 5m
  condition: selection | count(Image) by Hostname, User > 5
falsepositives:
  - 관리자/헬프데스크의 진단 작업, 로그온 스크립트
tags:
  - attack.discovery
  - attack.t1082
  - attack.t1016
  - attack.t1033
  - attack.t1057
fields: [Image, CommandLine, User, Hostname]
references:
  - https://github.com/SigmaHQ/sigma/tree/master/rules/windows/process_creation
```

### 3.8 Lateral Movement (TA0008)

| rule_id | name | ATT&CK | severity | data source | 탐지 로직(요약) | 대표 오탐 |
|---|---|---|---|---|---|---|
| PAW-R-0080 | PsExec 서비스 실행 | T1021.002 / T1570 | High | process_creation / pipe_created / security_event | `PSEXESVC` 서비스/파이프, ADMIN$ 접근, 자식 셸 | 정상 PsExec 운영 |
| PAW-R-0081 | WMI 원격 프로세스 생성 | T1047 / T1021 | High | process_creation | `wmic /node:<host> process call create` | 원격 관리 |
| PAW-R-0082 | WinRM 원격 실행 | T1021.006 | High | process_creation | 부모 `wsmprovhost.exe` → 셸/스크립트 | 정상 PowerShell Remoting |
| PAW-R-0083 | RDP 로그온 | T1021.001 | Medium | security_event | Event 4624 Logon Type 10, 비정상 출처 IP/시간 | 정상 원격 데스크톱 |
| PAW-R-0084 | SMB 관리 공유 파일 복사 | T1021.002 / T1570 | Medium | file_event / network_connection | `\\host\ADMIN$`/`C$`로 실행파일 쓰기 | 배포 도구 |
| PAW-R-0085 | 원격 스케줄 작업 등록 | T1053.005 | High | process_creation | `schtasks /s <host> /create` | IT 운영 |
| PAW-R-0086 | DCOM 측면 이동 | T1021.003 | High | process_creation | 부모 `mmc.exe`/`DllHost`가 원격 트리거 셸 생성 | 거의 없음 |

```yaml
id: PAW-R-0080
name: PsExec 유형 서비스 실행
description: PsExec 또는 유사 도구의 PSEXESVC 서비스/명명 파이프 생성 및 ADMIN$ 공유를 통한 원격 실행을 탐지한다. 서비스 설치(7045), 파이프 생성, 자식 셸을 종합.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_svc:
    Image|endswith: '\PSEXESVC.exe'
  selection_pipe:
    PipeName|contains:
      - '\PSEXESVC'
      - '\paexec'
      - '\remcom'
      - '\csexec'
  selection_child:
    ParentImage|endswith: '\PSEXESVC.exe'
    Image|endswith: ['\cmd.exe', '\powershell.exe']
  condition: 1 of selection_*
falsepositives:
  - 관리자가 Sysinternals PsExec을 정상 운영에 사용하는 경우(출처 호스트 알로우리스트)
tags:
  - attack.lateral-movement
  - attack.execution
  - attack.t1021.002
  - attack.t1570
  - attack.t1569.002
fields: [Image, ParentImage, PipeName, CommandLine, User, Hostname]
references:
  - https://lolbas-project.github.io/
  - https://attack.mitre.org/techniques/T1021/002/
```

```yaml
id: PAW-R-0081
name: WMI 원격 프로세스 생성 (wmic /node)
description: wmic.exe 또는 PowerShell이 /node: 원격 호스트 대상 process call create로 원격 명령을 실행하는 측면 이동을 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_wmic:
    Image|endswith: '\wmic.exe'
    CommandLine|contains|all:
      - '/node:'
      - 'process'
      - 'call'
      - 'create'
  selection_ps:
    CommandLine|contains|all:
      - 'Invoke-WmiMethod'
      - '-ComputerName'
      - 'Win32_Process'
  condition: selection_wmic or selection_ps
falsepositives:
  - 원격 관리/배포 자동화(관리 호스트 알로우리스트)
tags:
  - attack.lateral-movement
  - attack.execution
  - attack.t1047
  - attack.t1021.002
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1047/
```

```yaml
id: PAW-R-0082
name: WinRM(PowerShell Remoting) 원격 실행
description: wsmprovhost.exe를 부모로 하는 셸/스크립트 인터프리터 생성을 탐지한다. WinRM/PowerShell Remoting을 통한 원격 명령 실행 측면 이동 지표.
author: Pawprint Detection Engineering
status: stable
level: high
confidence: medium
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith: '\wsmprovhost.exe'
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\wscript.exe'
      - '\cscript.exe'
  condition: selection
falsepositives:
  - 정상 PowerShell Remoting 기반 관리 작업(관리 호스트/계정 알로우리스트)
tags:
  - attack.lateral-movement
  - attack.execution
  - attack.t1021.006
fields: [ParentImage, Image, CommandLine, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1021/006/
```

### 3.9 Collection (TA0009)

| rule_id | name | ATT&CK | severity | data source | 탐지 로직(요약) | 대표 오탐 |
|---|---|---|---|---|---|---|
| PAW-R-0090 | 아카이브 스테이징(암호 압축) | T1560.001 | Medium | process_creation | `rar/7z/winrar` + `-p`(암호) + 재귀 수집 | 정상 백업 |
| PAW-R-0091 | 화면 캡처 도구 | T1113 | Low | process_creation / api_event | 화면 캡처 API 반복 호출, 알려진 도구명 | 정상 캡처 앱 |
| PAW-R-0092 | 클립보드 수집 | T1115 | Low | api_event | 비정상 프로세스의 클립보드 반복 읽기 | 클립보드 관리자 |
| PAW-R-0093 | 키로깅 지표 | T1056.001 | Medium | api_event | `SetWindowsHookEx` WH_KEYBOARD_LL by 비신뢰 프로세스 | 입력기/매크로 |

```yaml
id: PAW-R-0090
name: 암호 보호 아카이브 스테이징
description: rar/7-zip/winrar 등으로 암호가 걸린 아카이브에 다수 파일을 수집하는 유출 전 데이터 스테이징을 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: medium
confidence: medium
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith:
      - '\rar.exe'
      - '\winrar.exe'
      - '\7z.exe'
      - '\7za.exe'
  selection_pwd:
    CommandLine|contains:
      - ' -p'
      - ' -hp'
      - ' a '
  condition: selection_img and selection_pwd
falsepositives:
  - 정상 백업/압축 작업(사용자 디렉터리 백업 등)
tags:
  - attack.collection
  - attack.t1560.001
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1560/001/
```

### 3.10 Command and Control (TA0011)

| rule_id | name | ATT&CK | severity | data source | 탐지 로직(요약) | 대표 오탐 |
|---|---|---|---|---|---|---|
| PAW-R-0100 | DNS 터널링 | T1071.004 | High | dns_query | 비정상적으로 긴/고엔트로피 서브도메인, TXT 급증, 단일 도메인 대량 질의 | DNS 기반 보안/CDN |
| PAW-R-0101 | C2 비커닝(주기적 외부 통신) | T1071.001 | Medium | network_connection | 고정 간격 반복 연결, 드문 목적지, 저변동 바이트 | 소프트웨어 폴링/텔레메트리 |
| PAW-R-0102 | 원격 접속 소프트웨어 | T1219 | Medium | process_creation / network_connection | `anydesk/teamviewer/ngrok/screenconnect` 미승인 실행 | 정상 원격 지원 |
| PAW-R-0103 | 인그레스 툴 전송 | T1105 | Medium | process_creation / network_connection | `curl/wget/certutil/bitsadmin`로 외부 바이너리 다운로드 | 소프트웨어 설치 |
| PAW-R-0104 | 웹셸 자식 프로세스 | T1505.003 | High | process_creation | `w3wp.exe`/`httpd` → `cmd/powershell/whoami` | 거의 없음 |

```yaml
id: PAW-R-0100
name: DNS 터널링 의심
description: 비정상적으로 긴 고엔트로피 서브도메인, TXT/NULL 레코드 급증, 단일 2차 도메인에 대한 대량 질의 등 DNS를 C2/유출 채널로 사용하는 터널링을 탐지한다.
author: Pawprint Detection Engineering
status: test
level: high
confidence: medium
logsource:
  category: dns_query
  product: windows
detection:
  selection_long:
    QueryName|re: '([a-zA-Z0-9+/=]{30,})\.'     # 30자 이상 고엔트로피 레이블
  selection_type:
    QueryType: ['TXT', 'NULL', 'CNAME']
  timeframe: 1m
  condition: selection_long or (selection_type | count(QueryName) by Hostname, ParentDomain > 50)
falsepositives:
  - DNS 기반 보안 제품, CDN, 일부 안티스팸(SPF/DKIM TXT 조회), 텔레메트리
tags:
  - attack.command-and-control
  - attack.exfiltration
  - attack.t1071.004
  - attack.t1048.003
fields: [QueryName, QueryType, Image, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1071/004/
```

```yaml
id: PAW-R-0101
name: C2 비커닝(주기적 외부 통신)
description: 외부 목적지에 대해 고정에 가까운 간격으로 반복되는 소량 연결(저변동 페이로드)을 통계적으로 탐지한다. 드물게 접속되는 목적지에 가중치를 둔다. 학습 기간 베이스라이닝 적용.
author: Pawprint Detection Engineering
status: experimental
level: medium
confidence: low
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    Initiated: true
    DestinationIsExternal: true
  timeframe: 1h
  condition: >
    selection | beacon_score(DestinationIp, interval_jitter < 0.15,
    connection_count > 12, bytes_stddev < 0.2) by SourceHost, DestinationIp, Image
falsepositives:
  - 소프트웨어 업데이트 폴링, 텔레메트리, 모니터링 에이전트(목적지 알로우리스트 + 베이스라이닝)
tags:
  - attack.command-and-control
  - attack.t1071.001
  - attack.t1571
fields: [SourceHost, DestinationIp, DestinationPort, Image, User]
references:
  - https://attack.mitre.org/techniques/T1071/001/
```

### 3.11 Exfiltration (TA0010)

| rule_id | name | ATT&CK | severity | data source | 탐지 로직(요약) | 대표 오탐 |
|---|---|---|---|---|---|---|
| PAW-R-0110 | 웹 서비스로 대용량 업로드 | T1567.002 | Medium | network_connection | 클라우드 스토리지(mega/dropbox/pastebin)로 대용량 송신 | 정상 백업/동기화 |
| PAW-R-0111 | C2 채널 대용량 유출 | T1041 | High | network_connection | 기존 C2 의심 연결 + 상향 바이트 급증 | 드묾 |
| PAW-R-0112 | 이동식 매체로 유출 | T1052.001 | Medium | file_event | 다량 파일이 USB(removable) 볼륨으로 복사 | 정상 백업 |

### 3.12 Impact (TA0040)

| rule_id | name | ATT&CK | severity | data source | 탐지 로직(요약) | 대표 오탐 |
|---|---|---|---|---|---|---|
| PAW-R-0120 | 섀도 복사본 삭제 | T1490 | Critical | process_creation | `vssadmin delete shadows`, `wmic shadowcopy delete` | 거의 없음 |
| PAW-R-0121 | 복구 비활성화 (bcdedit) | T1490 | High | process_creation | `bcdedit ... recoveryenabled no`, `bootstatuspolicy ignoreallfailures` | 거의 없음 |
| PAW-R-0122 | 백업/보안 서비스 중지 | T1489 | High | process_creation | `net stop`/`sc stop` 다수 DB/백업 서비스 | 유지보수 |
| PAW-R-0123 | 대량 파일 암호화 행위 | T1486 | Critical | file_event | 단일 프로세스가 단시간 다량 파일 수정+확장자 변경+랜섬노트 생성 | 대량 변환 작업 |
| PAW-R-0124 | 백업 카탈로그 삭제 (wbadmin) | T1490 | High | process_creation | `wbadmin delete catalog`, `wbadmin delete backup` | 백업 관리 |

```yaml
id: PAW-R-0120
name: 볼륨 섀도 복사본 삭제
description: vssadmin/wmic/PowerShell로 볼륨 섀도 복사본을 삭제하는 복구 방해(랜섬웨어 전형 행위)를 탐지한다.
author: Pawprint Detection Engineering
status: stable
level: critical
confidence: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_vss:
    Image|endswith: '\vssadmin.exe'
    CommandLine|contains|all: ['delete', 'shadows']
  selection_wmic:
    Image|endswith: '\wmic.exe'
    CommandLine|contains|all: ['shadowcopy', 'delete']
  selection_ps:
    CommandLine|contains: 'Get-WmiObject Win32_Shadowcopy'
  condition: 1 of selection_*
falsepositives:
  - 거의 없음 (정상 백업 솔루션은 자체 API 사용)
tags:
  - attack.impact
  - attack.t1490
fields: [Image, CommandLine, ParentImage, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1490/
```

```yaml
id: PAW-R-0123
name: 대량 파일 암호화 행위 (랜섬웨어)
description: 단일 프로세스가 짧은 시간에 다수 사용자 파일을 수정하면서 확장자를 일괄 변경하고 다수 디렉터리에 랜섬노트(readme/decrypt/how_to) 파일을 생성하는 랜섬웨어 암호화 행위를 탐지한다. 파일 변경 엔트로피 상승을 종합.
author: Pawprint Detection Engineering
status: test
level: critical
confidence: medium
logsource:
  category: file_event
  product: windows
detection:
  selection_mass:
    EventType: ['FileModify', 'FileRename']
  selection_note:
    TargetFilename|re: '(?i)(readme|decrypt|restore|how_?to_?decrypt|recover).*\.(txt|html|hta)$'
  timeframe: 2m
  condition: >
    (selection_mass | count(TargetFilename) by Image, Hostname > 100
     and distinct(FileExtensionChanged) > 0.8)
    or selection_note
falsepositives:
  - 대량 파일 변환/인덱싱/백업 복원 작업(프로세스 알로우리스트 + 임계값)
tags:
  - attack.impact
  - attack.t1486
fields: [Image, TargetFilename, EventType, User, Hostname]
references:
  - https://attack.mitre.org/techniques/T1486/
```

---

## 4. 행위 체인(상관) 룰

> 단일 이벤트로는 포착 불가능한 다단계/다중 호스트 패턴. 각 룰은 구성 트리거, 상관 키, 시간 윈도우, 출력을 정의한다. 단일 룰은 Low/Medium이라도 체인이 완성되면 High/Critical로 승격된다.

### Pawprint-C-0001 — 피싱 실행 체인 (Office→Script→Network→Drop→Execute)
- **trigger events**: PAW-R-0001(Office→인터프리터) → 인터프리터의 외부 network_connection → file_event(실행파일 드롭 to Temp/AppData) → 드롭된 파일 process_creation
- **correlation keys**: `Hostname`, process lineage(`ProcessGuid`→`ParentProcessGuid`)
- **time window**: 10분 (ordered)
- **output**: 전체 프로세스 트리 타임라인, 드롭 파일 해시, C2 목적지, risk=Critical
- **ATT&CK**: T1566.001, T1059, T1105, T1204.002

### Pawprint-C-0002 — 측면 이동 상관 (Host A outbound ↔ Host B inbound + child)
- **trigger events**: Host A에서 Host B로 SMB(445)/WMI(135)/WinRM(5985-5986)/RDP(3389) 아웃바운드 → 같은 시점 Host B에서 동일 포트 인바운드 로그온(4624) → Host B에서 원격 실행 자식(PAW-R-0080/0081/0082)
- **correlation keys**: `SrcHost`=A, `DstHost`=B, `User`, `DstPort`, 시간 근접
- **time window**: 5분 (ordered)
- **output**: A→B 이동 간선, 사용 프로토콜/계정, B의 실행 명령, risk=High
- **ATT&CK**: T1021.001/.002/.006, T1047

### Pawprint-C-0003 — 동일 계정 다중 호스트 로그온 버스트
- **trigger events**: 동일 `User`의 성공 로그온(4624) 또는 네트워크 로그온이 짧은 시간에 임계 수 이상의 서로 다른 `DstHost`에 발생
- **correlation keys**: `User`, distinct `DstHost` 집계
- **time window**: 10분, distinct host > 5
- **output**: 계정, 접속 호스트 목록/순서, 출처 IP, 자격증명 탈취/확산 의심, risk=High
- **ATT&CK**: T1021, T1078

### Pawprint-C-0004 — 캠페인 상관 (동일 해시/C2 across hosts)
- **trigger events**: 동일 파일 `Sha256` 또는 동일 C2 `DestinationIp`/`QueryName`이 복수 호스트에서 관측
- **correlation keys**: `Sha256` 또는 `DestinationIp`/`DomainName`, distinct `Hostname`
- **time window**: 24시간 (unordered), distinct host >= 2
- **output**: 영향 호스트 목록, 공통 IOC, 캠페인 그룹핑, risk=High
- **ATT&CK**: T1105, T1071

### Pawprint-C-0005 — 자격증명 탈취→확산 체인
- **trigger events**: PAW-R-0060/0061(LSASS 접근) on Host A → Host A에서 외부/내부 연결 → 동일 `User`로 다른 호스트 원격 로그온(Pawprint-C-0002/0003)
- **correlation keys**: `Hostname`(A), `User`(덤프 대상 계정), 이후 `DstHost`
- **time window**: 30분 (ordered)
- **output**: 탈취 지점→사용 지점 경로, 영향 계정, risk=Critical
- **ATT&CK**: T1003.001, T1550.002, T1021

### Pawprint-C-0006 — PsExec 전파 체인 (inbound SMB → 7045 → child)
- **trigger events**: Host B 인바운드 SMB(445) from Host A → Host B Event 7045(PAW-R-0022, PSEXESVC/의심 ImagePath) → PSEXESVC 자식 셸
- **correlation keys**: `DstHost`=B, `SrcHost`=A, 시간 근접, 서비스명
- **time window**: 3분 (ordered)
- **output**: 전파 간선, 서비스 세부, 실행 명령, risk=High
- **ATT&CK**: T1021.002, T1543.003, T1569.002, T1570

### Pawprint-C-0007 — 랜섬웨어 전개 체인
- **trigger events**: 정찰/권한 확보 → PAW-R-0120(섀도 삭제) → PAW-R-0122(서비스 중지) → PAW-R-0123(대량 암호화)
- **correlation keys**: `Hostname`, `Image`(또는 프로세스 계보)
- **time window**: 10분 (주로 ordered, 부분 순서 허용)
- **output**: 전개 단계 타임라인, 영향 파일 수, 즉시 격리 권고, risk=Critical
- **ATT&CK**: T1490, T1489, T1486

### Pawprint-C-0008 — 비커닝→스테이징→유출 체인
- **trigger events**: PAW-R-0101(비커닝) → PAW-R-0090(아카이브 스테이징) → PAW-R-0110/0111(대용량 아웃바운드)
- **correlation keys**: `Hostname`, `Image`, `DestinationIp`
- **time window**: 2시간 (ordered)
- **output**: C2 목적지, 스테이징 아카이브 경로, 유출량, risk=Critical
- **ATT&CK**: T1071.001, T1560.001, T1041, T1567

### Pawprint-C-0009 — 초기 실행 직후 영속화 설정
- **trigger events**: 의심 실행(PAW-R-0010/0011/0013 등) → 동일 계보에서 영속화(PAW-R-0020/0021/0022/0023) 생성
- **correlation keys**: `Hostname`, process lineage, `User`
- **time window**: 10분 (ordered)
- **output**: 실행→영속화 연결, 영속화 아티팩트, risk=High
- **ATT&CK**: T1059, T1547.001/T1053.005/T1543.003

### Pawprint-C-0010 — 정찰 버스트→측면 이동
- **trigger events**: PAW-R-0070/0076(정찰 버스트/AD 열거) → 같은 호스트/계정에서 PAW-R-0080/0081/0082(원격 실행)
- **correlation keys**: `Hostname`, `User`
- **time window**: 30분 (ordered)
- **output**: 정찰 대상→이동 경로, risk=High
- **ATT&CK**: T1087/T1018, T1021

### Pawprint-C-0011 — DCSync 선행 권한 상승 상관
- **trigger events**: 비-DC 호스트에서 관리자 로그온/권한 상승(PAW-R-0030/High 로그온) → 같은 호스트/계정에서 PAW-R-0064(DCSync)
- **correlation keys**: `User`, `SrcHost`(비 DC), 대상 DC
- **time window**: 1시간 (ordered)
- **output**: 상승→복제요청 경로, 영향 도메인, risk=Critical
- **ATT&CK**: T1548/T1078, T1003.006

### Pawprint-C-0012 — Kerberoast→오프라인 크랙→PtH 사용
- **trigger events**: PAW-R-0065(Kerberoasting) → 이후(수 시간) 동일 SPN 계정으로 비정상 로그온/PtH(PAW-R-0067)
- **correlation keys**: `TargetUserName`(SPN 계정), `User`
- **time window**: 24시간 (ordered)
- **output**: 요청된 SPN→사용 계정 연결, risk=High
- **ATT&CK**: T1558.003, T1550.002

---

## 5. 심각도 & 우선순위 가이드

### 5.1 최종 점수 산출
`risk_score = base(level) × weight(confidence) × chain_multiplier`

| level | base | confidence | weight |
|---|---|---|---|
| Critical | 90 | high | 1.0 |
| High | 70 | medium | 0.8 |
| Medium | 40 | low | 0.6 |
| Low | 15 | | |

- 행위 체인 완성 시 `chain_multiplier` 1.3~1.6 적용으로 승격.

### 5.2 심각도 → 자동 대응 적격성

| risk / level | 자동 대응 기본 정책 | 비고 |
|---|---|---|
| Critical & confidence high | **호스트 격리 + 프로세스 종료** 자동 실행(옵트인) | LSASS 덤프, 랜섬웨어 체인, DCSync |
| Critical & confidence medium | 프로세스 종료 + 격리 **승인 대기** | 오탐 여지 있는 통계 룰 |
| High | **프로세스 차단/중단** 후보, SOC 즉시 알림 | 측면 이동, UAC 우회 |
| Medium | 알림만, 자동 대응 없음 | 조사 큐 |
| Low | 상관 입력 전용, 알림 억제(헌팅 가시화만) | 단독 알림 금지 |

- **자동 대응 전제**: `status: stable` + `confidence: high` 룰만 기본 자동 차단 대상. `test`/`experimental`은 모니터 모드.
- 자동 격리는 서버 정책에서 전역 옵트인, 중요 자산(DC, 서버)은 추가 승인 단계.

---

## 6. 룰팩 구성

룰은 배포/운영 단위인 **룰팩**으로 묶는다. 설치 직후 기본 활성화 여부(enablement default)는 아래와 같다.

| 룰팩 | 포함 룰(예) | 기본 상태 | 모드 |
|---|---|---|---|
| **Core** | PAW-R-0010/0011/0013/0017/0040/0041/0042/0043/0060/0120/0123, Pawprint-C-0001/0007 | 활성 | 차단 가능(stable+high) |
| **LOLBin** | PAW-R-0013/0017/0042/0043/0046/0047/0048/0049/0053 | 활성 | 경보 |
| **Credential-Access** | PAW-R-0060~0067, Pawprint-C-0005/0011/0012 | 활성 | 차단 가능 |
| **Lateral-Movement** | PAW-R-0080~0086, Pawprint-C-0002/0003/0006 | 활성 | 경보→상관 승격 |
| **Persistence** | PAW-R-0020~0029, Pawprint-C-0009 | 활성 | 경보 |
| **Privilege-Escalation** | PAW-R-0030~0033 | 활성 | 경보 |
| **Discovery** | PAW-R-0070~0076, Pawprint-C-0010 | 활성(Low는 상관 전용) | 억제/상관 |
| **C2-Exfil** | PAW-R-0100~0104/0110~0112, Pawprint-C-0004/0008 | 활성(통계 룰은 베이스라이닝 후) | 경보 |
| **Impact-Ransomware** | PAW-R-0120~0124, Pawprint-C-0007 | 활성 | 차단 가능 |
| **Initial-Access** | PAW-R-0001~0004, Pawprint-C-0001 | 활성 | 경보 |

### 6.1 활성화 원칙
- **기본 활성(on-by-default)**: 모든 `stable` 룰팩. `experimental`/`test` 룰(DNS 터널링, 비커닝, 인젝션, 대량 암호화 등)은 **모니터 모드**로 7일 베이스라이닝 후 경보/차단 승격.
- **자동 대응 활성**: Core, Credential-Access, Impact-Ransomware 룰팩 중 `stable+confidence high`만 조직 옵트인 시 자동 차단.
- **의존성**: 행위 체인 룰(`Pawprint-C-*`)은 입력이 되는 단일 룰이 활성화되어 있어야 동작하므로, 룰팩은 체인이 참조하는 하위 룰을 함께 포함.
- **운영 환경 프로파일**: 워크스테이션/서버/도메인 컨트롤러별 프로파일로 임계값·예외(예: DC는 WMI/복제 정상 트래픽 많음)를 분리.

---

## 7. 참고 문헌

- MITRE ATT&CK (Enterprise matrix, 전술/기법): https://attack.mitre.org/
  - T1047 WMI: https://attack.mitre.org/techniques/T1047/
  - T1003.001 LSASS Memory: https://attack.mitre.org/techniques/T1003/001/
  - T1003.002 SAM: https://attack.mitre.org/techniques/T1003/002/
  - T1003.006 DCSync: https://attack.mitre.org/techniques/T1003/006/
  - T1558.003 Kerberoasting: https://attack.mitre.org/techniques/T1558/003/
  - T1546.003 WMI Event Subscription: https://attack.mitre.org/techniques/T1546/003/
  - T1548.002 Bypass UAC: https://attack.mitre.org/techniques/T1548/002/
  - T1021.002 SMB/Admin Shares: https://attack.mitre.org/techniques/T1021/002/
  - T1021.006 WinRM: https://attack.mitre.org/techniques/T1021/006/
  - T1490 Inhibit System Recovery: https://attack.mitre.org/techniques/T1490/
  - T1486 Data Encrypted for Impact: https://attack.mitre.org/techniques/T1486/
  - T1071.004 DNS: https://attack.mitre.org/techniques/T1071/004/
- SigmaHQ (룰 포맷 및 Windows 룰 카테고리): https://github.com/SigmaHQ/sigma
  - process_creation 룰: https://github.com/SigmaHQ/sigma/tree/master/rules/windows/process_creation
  - 인코딩 PowerShell 룰(PAW-R-0010 기반): https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml
- Elastic Detection Rules (커버리지 참조): https://github.com/elastic/detection-rules
- LOLBAS Project (living-off-the-land 바이너리): https://lolbas-project.github.io/
  - Certutil: https://lolbas-project.github.io/lolbas/Binaries/Certutil/
  - Mshta: https://lolbas-project.github.io/lolbas/Binaries/Mshta/
  - Regsvr32: https://lolbas-project.github.io/lolbas/Binaries/Regsvr32/
  - Rundll32: https://lolbas-project.github.io/lolbas/Binaries/Rundll32/
  - Comsvcs: https://lolbas-project.github.io/lolbas/Libraries/Comsvcs/
