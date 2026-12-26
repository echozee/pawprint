// raii.h
// 유저모드 공용 RAII 래퍼 모음.
// 전역 코딩 표준: raw pointer / raw handle 소유 금지. 모든 OS 리소스는 아래 래퍼로 감싼다.
// C++17.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winsvc.h>
#include <utility>

namespace pawprint {

// 임의의 OS 핸들을 닫는 정책을 템플릿 인자로 받는 범용 고유 핸들 래퍼.
// - ClosePolicy::INVALID : "닫을 필요 없는 값"
// - ClosePolicy::close(h) : 실제 해제
template <typename HandleT, typename ClosePolicy>
class UniqueResource {
public:
    UniqueResource() noexcept : value_(ClosePolicy::INVALID) {}
    explicit UniqueResource(HandleT value) noexcept : value_(value) {}

    // 복사 금지(소유권 중복 방지), 이동만 허용.
    UniqueResource(const UniqueResource&) = delete;
    UniqueResource& operator=(const UniqueResource&) = delete;

    UniqueResource(UniqueResource&& other) noexcept : value_(other.value_) {
        other.value_ = ClosePolicy::INVALID;
    }
    UniqueResource& operator=(UniqueResource&& other) noexcept {
        if (this != &other) {
            reset();
            value_ = other.value_;
            other.value_ = ClosePolicy::INVALID;
        }
        return *this;
    }

    ~UniqueResource() noexcept { reset(); }

    // 유효성 검사. 모든 함수는 사용 전 이 값을 확인해야 한다.
    bool valid() const noexcept { return value_ != ClosePolicy::INVALID; }
    explicit operator bool() const noexcept { return valid(); }

    HandleT get() const noexcept { return value_; }

    // 소유권 포기(해제하지 않고 값만 넘긴다).
    HandleT release() noexcept {
        HandleT tmp = value_;
        value_ = ClosePolicy::INVALID;
        return tmp;
    }

    // 기존 리소스를 해제하고 새 값을 보관.
    void reset(HandleT value = ClosePolicy::INVALID) noexcept {
        if (value_ != ClosePolicy::INVALID) {
            ClosePolicy::close(value_);
        }
        value_ = value;
    }

private:
    HandleT value_;
};

// 일반 커널 핸들(HANDLE) 해제 정책. INVALID_HANDLE_VALUE 와 nullptr 모두 처리.
struct HandleClosePolicy {
    static constexpr HANDLE INVALID = nullptr;
    static void close(HANDLE h) noexcept {
        if (h != nullptr && h != INVALID_HANDLE_VALUE) {
            ::CloseHandle(h);
        }
    }
};

// CreateFile 계열은 실패 시 INVALID_HANDLE_VALUE 를 돌려주므로 별도 정책이 필요하다.
struct FileHandleClosePolicy {
    static const HANDLE INVALID;  // = INVALID_HANDLE_VALUE (cpp 에서 정의)
    static void close(HANDLE h) noexcept {
        if (h != nullptr && h != INVALID_HANDLE_VALUE) {
            ::CloseHandle(h);
        }
    }
};

// SC_HANDLE(서비스 제어 관리자) 해제 정책.
struct ScHandleClosePolicy {
    static constexpr SC_HANDLE INVALID = nullptr;
    static void close(SC_HANDLE h) noexcept {
        if (h != nullptr) {
            ::CloseServiceHandle(h);
        }
    }
};

// 로컬 메모리(LocalAlloc) 해제 정책. LookupAccountSid 등에서 사용.
struct LocalMemClosePolicy {
    static constexpr HLOCAL INVALID = nullptr;
    static void close(HLOCAL h) noexcept {
        if (h != nullptr) {
            ::LocalFree(h);
        }
    }
};

using UniqueHandle = UniqueResource<HANDLE, HandleClosePolicy>;
using UniqueFileHandle = UniqueResource<HANDLE, FileHandleClosePolicy>;
using UniqueServiceHandle = UniqueResource<SC_HANDLE, ScHandleClosePolicy>;
using UniqueLocalMem = UniqueResource<HLOCAL, LocalMemClosePolicy>;

// Win32 CRITICAL_SECTION 을 RAII 로 감싼 경량 락.
class CriticalSection {
public:
    CriticalSection() noexcept { ::InitializeCriticalSection(&cs_); }
    ~CriticalSection() noexcept { ::DeleteCriticalSection(&cs_); }

    CriticalSection(const CriticalSection&) = delete;
    CriticalSection& operator=(const CriticalSection&) = delete;

    void lock() noexcept { ::EnterCriticalSection(&cs_); }
    void unlock() noexcept { ::LeaveCriticalSection(&cs_); }

private:
    CRITICAL_SECTION cs_;
};

// scope 기반 락 가드.
class ScopedLock {
public:
    explicit ScopedLock(CriticalSection& cs) noexcept : cs_(cs) { cs_.lock(); }
    ~ScopedLock() noexcept { cs_.unlock(); }
    ScopedLock(const ScopedLock&) = delete;
    ScopedLock& operator=(const ScopedLock&) = delete;

private:
    CriticalSection& cs_;
};

}  // namespace pawprint
