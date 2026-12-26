# agent/common — 공용 유틸리티

Pawprint 센서(유저모드 서비스)와 일부 호스트 측 코드가 공유하는 공통 모듈이다.
드라이버(커널)는 이 폴더를 사용하지 않는다(커널은 `driver/kernel_raii.h` 별도 사용).

## 구성

| 파일 | 역할 | 실제 구현 여부 |
|---|---|---|
| `raii.h` / `raii.cpp` | OS 핸들 RAII 래퍼(`UniqueHandle`, `UniqueFileHandle`, `UniqueServiceHandle`, `UniqueLocalMem`), `CriticalSection`, `ScopedLock` | 실제 구현 |
| `logging.h` / `logging.cpp` | 스레드 안전 경량 로거(파일 + OutputDebugString) | 실제 구현 |
| `json_writer.h` / `json_writer.cpp` | 의존성 없는 스트리밍 JSON 직렬화기(이벤트 업로드 핫패스) | 실제 구현 |
| `json_parser.h` / `json_parser.cpp` | 의존성 없는 재귀 하향 JSON 파서(서버 응답 파싱) | 실제 구현 |
| `contract.h` / `contract.cpp` | 서버 HTTP+JSON 계약 구조체 + 직렬화/역직렬화 | 실제 구현 |

## JSON 전략 (외부 패키지 매니저 불가 대응)

이 환경에는 패키지 매니저가 없으므로 **이벤트 업로드 경로는 직접 작성한 최소 JSON
직렬화기(`json_writer`)** 를 사용한다. 외부 라이브러리 의존이 전혀 없다.

### 선택: nlohmann/json 벤더링 (불필요하지만 참고)

더 복잡한 파싱이 필요하면 단일 헤더 `nlohmann/json.hpp` 를 벤더링할 수 있다.
패키지 매니저 없이 가져오는 방법:

```bash
# 인터넷이 되는 머신에서 1회 내려받아 소스 트리에 커밋한다.
curl -L -o agent/common/third_party/nlohmann/json.hpp \
  https://github.com/nlohmann/json/releases/download/v3.11.3/json.hpp
```

그 뒤 `#include "third_party/nlohmann/json.hpp"` 로 사용한다. 단, 현재 코드는
이 라이브러리 없이도 전부 동작하도록 작성되어 있어 **기본 빌드에는 필요 없다.**

## 코딩 표준 준수

- raw owning pointer 없음. 모든 OS 리소스는 `UniqueResource<>` 파생 래퍼로 소유.
- 함수마다 에러 처리, 포맷/복사 시 버퍼 크기 명시적 체크(`_snprintf_s`, `_TRUNCATE`).
- 주석 한국어, 식별자 영어, 상수 `UPPER_SNAKE_CASE`, 클래스 `PascalCase`, 변수 `camelCase`.
