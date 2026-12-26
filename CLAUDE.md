# Pawprint 프로젝트 지침

- 세션 시작 시 `docs/HANDOFF.md` 를 먼저 읽는다. 현재 상태(§2), 빌드·배포 환경(§3), 결정된 설계(§6), 할 일(§7)이 거기 있다.
- 작업을 마치면 `docs/HANDOFF.md` 의 §2 와 §7 을 갱신한다. 이 문서가 PC 와 세션을 넘어 이어지는 기억이다.
- 소스는 UTF-8 한국어 주석. MSVC 는 `/utf-8`, `.ps1`/`.nsi` 는 UTF-8 BOM. 백슬래시 경로가 있는 파일은 Bash heredoc 대신 Write/Edit 툴로 쓴다.
- 커널 드라이버 새 빌드는 `sc config PawDrv start= demand` 로 먼저 올려 검증한 뒤 auto 로 바꾼다.
