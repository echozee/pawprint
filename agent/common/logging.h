// logging.h
// 유저모드 서비스용 경량 로거. 파일 + OutputDebugString 으로 기록.
// 스레드 안전(내부 CRITICAL_SECTION). C++17.
#pragma once

#include <string>
#include <cstdarg>

namespace pawprint {

enum class LogLevel {
    DEBUG = 0,
    INFO = 1,
    WARN = 2,
    ERR = 3,  // ERROR 는 windows.h 매크로와 충돌하므로 ERR 로 명명
};

// 전역 로거 초기화/해제. 서비스 시작 시 1회 호출.
// logPath 가 비어 있으면 파일 기록 없이 디버거 출력만 수행한다.
// 반환: 성공 여부(파일 열기 실패 시 false 이지만 디버거 출력은 계속 가능).
bool InitLogging(const std::wstring& logPath, LogLevel minLevel);
void ShutdownLogging() noexcept;

// printf 형식 로그. 모든 호출은 내부에서 버퍼 크기를 체크한다.
void LogWrite(LogLevel level, const char* fmt, ...);

// 편의 매크로.
#define PAW_LOG_DEBUG(...) ::pawprint::LogWrite(::pawprint::LogLevel::DEBUG, __VA_ARGS__)
#define PAW_LOG_INFO(...)  ::pawprint::LogWrite(::pawprint::LogLevel::INFO, __VA_ARGS__)
#define PAW_LOG_WARN(...)  ::pawprint::LogWrite(::pawprint::LogLevel::WARN, __VA_ARGS__)
#define PAW_LOG_ERROR(...) ::pawprint::LogWrite(::pawprint::LogLevel::ERR, __VA_ARGS__)

}  // namespace pawprint
