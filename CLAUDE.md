# Pawprint 프로젝트 지침

- 세션 시작 시 작업 메모(`docs/HANDOFF.md` — 로컬 전용, 저장소에 포함하지 않는다)를 먼저 읽는다. 현재 상태,
  빌드·배포 환경, 결정된 설계, 할 일이 거기 있다. 작업을 마치면 현재 상태와 할 일을 갱신한다.
- VM 배포·설치·발화 테스트는 `.claude/skills/vm-test` 의 절차와 `.claude/vm/` 스크립트를 쓴다.
- 소스는 UTF-8 한국어 주석. MSVC 는 `/utf-8`, `.ps1`/`.nsi` 는 UTF-8 BOM. 백슬래시 경로가 있는 파일은 Bash heredoc 대신 Write/Edit 툴로 쓴다.
- 커널 드라이버 새 빌드는 `sc config PawDrv start= demand` 로 먼저 올려 검증한 뒤 auto 로 바꾼다.
