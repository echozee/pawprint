# third_party

외부 라이브러리를 그대로 두는 자리. 저장소에는 커밋하지 않으므로(용량) 빌드 전에 직접 내려받는다.

## sqlite

- 필요한 파일: `sqlite/sqlite3.c`, `sqlite/sqlite3.h` (amalgamation)
- 받는 곳: https://sqlite.org/download.html 의 `sqlite-amalgamation-*.zip`
- 쓰는 곳: `agent/service` 가 로컬 이벤트 저장소(`events.db`, WAL)로 정적 링크한다.
  자세한 설계는 `docs/COLLECTION_TIERS.md` §6.

압축을 풀어 `sqlite3.c` 와 `sqlite3.h` 두 파일만 `agent/third_party/sqlite/` 에 복사하면 된다.
