# CMakeLists.txt
# PawSensor.exe — Pawprint EDR 유저모드 센서 서비스(C++17, MSVC).
# VS 2026(MSVC 14.51) + VS 내장 CMake 로 빌드 검증 완료(2026-10-24). /utf-8 필수(아래 참고).
#
# 빌드 예:
#   cmake -S agent/service -B build/service -A x64
#   cmake --build build/service --config Release
#
# 의존 라이브러리(전부 Windows SDK 기본 제공, vcpkg 불필요):
#   winhttp  : HTTP+JSON 트랜스포트
#   bcrypt   : SHA-256 해시(CNG)
#   crypt32  : 인증서(향후 사용)
#   wintrust : Authenticode 서명 검증(WinVerifyTrust)
#   fltlib   : 미니필터 통신 포트(FilterConnect/SendMessage)
#   rpcrt4   : UUID 생성(UuidCreate)
#   advapi32 : SCM/SID/레지스트리
#   ole32    : (옵션) COM 유틸
#   tdh      : (향후) ETW 이벤트 파싱

cmake_minimum_required(VERSION 3.20)
project(PawSensor C CXX)  # C: SQLite amalgamation

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT WIN32)
  message(FATAL_ERROR "PawSensor 는 Windows 전용입니다.")
endif()

# Unicode 기본.
add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)

# MSVC 경고 수준(C++ 전용 플래그는 제너레이터 표현식으로 한정 — C 로 컴파일되는 sqlite3.c 보호).
if(MSVC)
  # /utf-8: 소스가 UTF-8(한국어 주석)이므로 코드페이지 오인(C4819) 방지.
  add_compile_options(/utf-8 $<$<COMPILE_LANGUAGE:CXX>:/W4> $<$<COMPILE_LANGUAGE:CXX>:/permissive->)
endif()

set(COMMON_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../common")

# SQLite(amalgamation, 정적 링크). 소스는 사용자가 받아 둔 agent/third_party/sqlite.
set(SQLITE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../third_party/sqlite")
add_library(sqlite3 STATIC "${SQLITE_DIR}/sqlite3.c")
target_include_directories(sqlite3 PUBLIC "${SQLITE_DIR}")
target_compile_definitions(sqlite3 PRIVATE
  SQLITE_THREADSAFE=1            # 직렬화 모드(FULLMUTEX 로 열어 방어)
  SQLITE_OMIT_LOAD_EXTENSION     # 확장 로드 차단(공격면 축소)
  SQLITE_OMIT_DEPRECATED
  SQLITE_DQS=0                   # 큰따옴표 문자열 리터럴 금지(SQL 실수 방지)
  SQLITE_DEFAULT_WAL_SYNCHRONOUS=1
)
if(MSVC)
  target_compile_options(sqlite3 PRIVATE /W0)  # 서드파티 소스는 경고 억제
endif()

set(SOURCES
  main.cpp
  config.cpp
  collector/collector.cpp
  collector/etw_consumer.cpp
  enrich/enrich.cpp
  transport/http_transport.cpp
  responder/responder.cpp
  selfprotect/selfprotect.cpp
  localrules/localrules.cpp
  localrules/matcher.cpp
  localrules/bundle.cpp
  collection/tier.cpp
  store/eventstore.cpp
  # 공용 모듈.
  ${COMMON_DIR}/raii.cpp
  ${COMMON_DIR}/logging.cpp
  ${COMMON_DIR}/json_writer.cpp
  ${COMMON_DIR}/json_parser.cpp
  ${COMMON_DIR}/contract.cpp
)

add_executable(PawSensor ${SOURCES})

# 헤더 포함 경로(공용 + 드라이버 공유 헤더 event_format.h).
target_include_directories(PawSensor PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${COMMON_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/../driver
)

target_link_libraries(PawSensor PRIVATE
  sqlite3
  winhttp
  bcrypt
  crypt32
  wintrust
  fltlib
  rpcrt4
  advapi32
  ole32
)

# 서비스는 콘솔 서브시스템(SCM 디스패치). wmain 진입점.
set_target_properties(PawSensor PROPERTIES
  OUTPUT_NAME "PawSensor"
)

# PawRulesTest.exe — 로컬 룰 번들 검증 도구(서비스와 같은 로더·매처 사용).
#   PawRulesTest.exe ..\..\rules\local\localrules.json
add_executable(PawRulesTest
  localrules/rules_selftest.cpp
  localrules/matcher.cpp
  localrules/bundle.cpp
  collection/tier.cpp
  ${COMMON_DIR}/raii.cpp
  ${COMMON_DIR}/json_parser.cpp
  ${COMMON_DIR}/json_writer.cpp
  ${COMMON_DIR}/contract.cpp
)
target_include_directories(PawRulesTest PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${COMMON_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/../driver
)
target_link_libraries(PawRulesTest PRIVATE advapi32)

# --- 대체 빌드(참고) ---
# cmake 가 없으면 MSVC 개발자 명령 프롬프트에서 직접 컴파일할 수 있다(경로 주의):
#   cl /std:c++17 /EHsc /DUNICODE /D_UNICODE /I ..\common /I ..\driver ^
#      main.cpp config.cpp collector\*.cpp enrich\*.cpp transport\*.cpp ^
#      responder\*.cpp selfprotect\*.cpp localrules\*.cpp ^
#      ..\common\raii.cpp ..\common\logging.cpp ..\common\json_writer.cpp ^
#      ..\common\json_parser.cpp ..\common\contract.cpp ^
#      /link winhttp.lib bcrypt.lib crypt32.lib wintrust.lib fltlib.lib ^
#            rpcrt4.lib advapi32.lib ole32.lib /OUT:PawSensor.exe
