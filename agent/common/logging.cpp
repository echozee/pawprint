// logging.cpp
// logging.h 구현.
#include "logging.h"
#include "raii.h"

#include <cstdio>
#include <ctime>
#include <mutex>

namespace pawprint {

namespace {

// 로거 내부 상태. 전역 1개. RAII 핸들로 파일을 관리한다.
struct LoggerState {
    CriticalSection lock;
    UniqueFileHandle file;      // 로그 파일 핸들(없을 수 있음)
    LogLevel minLevel = LogLevel::INFO;
    bool initialized = false;
};

LoggerState& State() {
    static LoggerState state;  // C++11 이상 함수-지역 정적은 스레드 안전 초기화
    return state;
}

const char* LevelName(LogLevel level) noexcept {
    switch (level) {
        case LogLevel::DEBUG: return "DEBUG";
        case LogLevel::INFO:  return "INFO";
        case LogLevel::WARN:  return "WARN";
        case LogLevel::ERR:   return "ERROR";
        default:              return "?";
    }
}

}  // namespace

bool InitLogging(const std::wstring& logPath, LogLevel minLevel) {
    LoggerState& s = State();
    ScopedLock guard(s.lock);
    s.minLevel = minLevel;
    s.initialized = true;

    if (logPath.empty()) {
        return true;  // 파일 없이 디버거 출력만
    }

    // CREATE_ALWAYS 대신 OPEN_ALWAYS + 끝으로 이동(append).
    HANDLE raw = ::CreateFileW(
        logPath.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        // 파일 실패해도 디버거 출력은 가능하므로 false 만 반환.
        return false;
    }
    s.file.reset(raw);
    return true;
}

void ShutdownLogging() noexcept {
    LoggerState& s = State();
    ScopedLock guard(s.lock);
    s.file.reset();
    s.initialized = false;
}

void LogWrite(LogLevel level, const char* fmt, ...) {
    if (fmt == nullptr) {
        return;  // 에러 처리: 포맷 문자열 누락
    }
    LoggerState& s = State();

    // 레벨 필터링(초기화 전이라도 안전하게 동작).
    if (static_cast<int>(level) < static_cast<int>(s.minLevel)) {
        return;
    }

    // 1) 가변 인자를 고정 크기 버퍼에 포맷. 버퍼 크기 명시적 체크.
    char body[2048];
    va_list args;
    va_start(args, fmt);
    int written = _vsnprintf_s(body, sizeof(body), _TRUNCATE, fmt, args);
    va_end(args);
    if (written < 0) {
        // 포맷 실패 시 절단된 내용이라도 기록 시도.
        body[sizeof(body) - 1] = '\0';
    }

    // 2) 타임스탬프 + 레벨 prefix 구성.
    SYSTEMTIME st;
    ::GetSystemTime(&st);
    char line[2304];
    int lineLen = _snprintf_s(
        line, sizeof(line), _TRUNCATE,
        "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ [%s] %s\r\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
        st.wMilliseconds, LevelName(level), body);
    if (lineLen < 0) {
        lineLen = static_cast<int>(sizeof(line)) - 1;
        line[lineLen] = '\0';
    }

    // 3) 디버거로 항상 출력.
    ::OutputDebugStringA(line);

    // 4) 파일 기록(열려 있을 때만). 쓰기 바이트 수를 체크.
    ScopedLock guard(s.lock);
    if (s.file.valid()) {
        DWORD toWrite = static_cast<DWORD>(lineLen);
        DWORD actuallyWritten = 0;
        BOOL ok = ::WriteFile(s.file.get(), line, toWrite, &actuallyWritten, nullptr);
        (void)ok;  // 로깅 경로에서 재귀 로깅을 피하기 위해 실패는 무시
    }
}

}  // namespace pawprint
