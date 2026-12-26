# Pawprint 로컬 룰 · 오프라인 자동 대응 설계 (초안, 2026-10-24)

## 1. 원칙
- 서버가 탐지·대응 결정의 단일 권위. 로컬 룰은 서버 룰팩의 **서명된 미러**이며 독자 룰을 갖지 않는다.
- 온라인: 로컬 매칭은 **태그만**(이벤트 fields.local_rule_id/local_level). 대응은 서버 정책(승인 또는 RS-09 자동)이 결정.
- 오프라인: 사전 승인(preauthorized) 액션이 붙은 로컬 룰만 센서가 직접 실행하고, 결과를 기록해 재연결 시 보고.
- baseline 룰(PAW-B-*)은 어떤 경우에도 로컬 대응 대상이 아니다.

## 2. 로컬 미러 후보 기준(모두 충족)
1. 단일 이벤트로 판정 가능(상관·집계 불필요)
2. level critical(또는 credential/ransomware 계열 high) + confidence ≥ 80 + status stable
3. 오탐 비용 < 대응 비용(예: LSASS 덤프 → 프로세스 종료는 허용)
4. 대응이 호스트 안에서 완결: KILL_PROCESS, BLOCK_NETWORK(특정 IP/포트). COLLECT_FILE 은 로컬 수집 후 지연 업로드. ISOLATE_HOST 는 기본 비허용(오프라인 격리는 복구가 어려움)

예) Pawprint-CRED-0007 Unsigned→LSASS 접근: preauthorized KILL_PROCESS(source pid).
    PAW-R-0010 인코딩 PowerShell(high/80): tag 만. PAW-B-0005: 해당 없음.

## 3. 오프라인 판정(센서)
- 하트비트(30s) 연속 3회 실패 **그리고** 이벤트 전송이 spool 로 전환된 지 90s 경과 → OFFLINE.
- 하트비트 1회 성공 → ONLINE(히스테리시스로 플래핑 방지).
- 격리(ISOLATE_HOST) 중에는 서버 허용 IP 가 열려 있어 오프라인으로 오판하지 않음. 온라인이면 로컬 실행 금지(그레이존은 서버 책임).

## 4. 정책 데이터 모델(서버 → 센서, ed25519 서명)
LocalRuleBundle {
  version, issued_at, signature,
  offline_policy: { heartbeat_fail_threshold: 3, min_offline_sec: 90,
                    allow_actions: [KILL_PROCESS, BLOCK_NETWORK], max_actions_per_hour: 5,
                    protected_images: [lsass.exe, csrss.exe, wininit.exe, services.exe, PawSensor.exe] },
  rules: [{ id, name, level, confidence, technique,
            match: { event_type, conditions(Sigma 부분집합: equals/endswith/contains/not, and/or) },
            response: { mode: log|tag|preauthorized, actions: [{type, target: event.pid|fields.dst_ip ...}] } }]
}
- 배포: GET /api/local-rules (서명 포함). 하트비트 응답에 bundle_version 을 실어 변경 시에만 받는다.
- 센서 검증: 기존 ServerPublicKeyB64 로 서명 검증(현재 MVP 미구현 → 구현 필요). 검증 실패 시 이전 번들 유지.

## 5. 서버 변경
- detect.Rule 에 Enabled, Status(stable/test), LocalMirror, AutoResponse{Enabled, Actions, ExcludeHostGroups} 추가.
- /api/rules GET, PATCH(enable, severity override, local_mirror, auto_response). 콘솔 룰 화면에 토글.
- RS-09 자동 대응: Evaluate 에서 threat 매칭 + AutoResponse.Enabled + 호스트가 보호 그룹 아님 → EnqueueCommand(issued_by="auto-policy", threat_id) 즉시 + 감사 로그(RS-07).
- 로컬 태그 수신: fields.local_rule_id 가 있으면 Detection.LocalDetected=true, 로컬-서버 판정 불일치 카운터.
- 오프라인 실행 보고: POST /v1/command-results 에 command_id "LOCAL-<event_id>-<rule_id>" 허용 → Command 레코드(state done, issued_by "sensor-offline") 생성 + 위협 THR-<host>-<process_guid> upsert.

## 6. 센서 변경
- LocalRules(하드코딩 2개) → 번들 기반 매처. 두 룰은 endswith/contains/equals 조합으로 표현 가능.
- OnEvent: 매칭 → fields 태그(공통) → OFFLINE 이고 mode=preauthorized 이면 OfflineResponder:
  allow_actions·protected_images·rate limit 검사 → 합성 Command 로 responder_->Execute → 결과를 state 디렉터리에 영속(재부팅 생존) → 재연결 시 서버 보고.
- 자기 보호: PawSensor/PawDrv·시스템 크리티컬 프로세스 종료 금지, 서버 허용 IP 차단 금지.
- 처음에는 dry-run(로그만) → 조직 옵트인 후 실행.

## 7. 단계
1. 서버 Rule 메타 + /api/rules + 콘솔 토글, 센서 로컬 태그 전송(위험 없음)
2. 서명된 번들 배포 + 번들 매처(하드코딩 제거), 오프라인 대응 dry-run
3. 오프라인 자동 대응 실행·보고·감사, 서버 RS-09 옵트인
4. 보호 자산 그룹·추가 승인 단계·상한 튠

## 8. 결정 필요
- 오프라인 임계치 기본값(3회/90s) 확정
- ISOLATE_HOST 오프라인 허용 여부(권고: 비허용)
- 자동 대응 기본 옵트인 범위(권고: Credential-Access 룰팩의 stable+high 만)
