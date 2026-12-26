// kernel_raii.h
// 커널 모드 RAII 래퍼 모음.
//
// === raw pointer 금지 규칙에 대한 예외 문서화 ===
// 전역 표준은 raw pointer 소유를 금지하지만, 커널 모드에서는 STL/스마트 포인터를
// 쓸 수 없고 다수의 커널 객체가 "불투명 핸들/쿠키/포인터" 형태다. 따라서 커널에서는
// 아래 RAII 래퍼 클래스들이 유일한 소유자가 되어 생성/해제를 한 곳에서 묶는다.
// 래퍼가 보관하는 커널 포인터/쿠키는 "소유된 raw 저장소"가 아니라 RAII 가 관리하는
// 내부 표현이며, 외부로는 절대 소유권이 새지 않는다. 이 파일이 그 예외의 경계다.
#pragma once

#include <ntifs.h>
#include <fltKernel.h>

// 커널에는 <new> 가 없어 배치 new/delete 를 직접 선언한다. CRT(atexit) 가 없으므로 생성자를
// 가진 전역 객체는 링크되지 않고, 대신 정적 저장소에 DriverEntry 가 배치 new 로 생성한다.
inline void* __cdecl operator new(size_t, void* where) noexcept { return where; }
inline void __cdecl operator delete(void*, void*) noexcept {}

namespace pawprint {

// ── 1) 룩어사이드 리스트 래퍼 ──────────────────────────────────────────────
// 이벤트 레코드 할당용 NPAGED 룩어사이드. 초기화/삭제를 RAII 로 묶는다.
class LookasideList {
public:
    LookasideList() : initialized_(false) {}

    // 생성은 Init 로 분리(DriverEntry 에서 상태 반환 필요).
    NTSTATUS Init(SIZE_T blockSize, ULONG tag) {
        if (initialized_) {
            return STATUS_ALREADY_INITIALIZED;  // 에러 처리: 중복 초기화 방지
        }
        // ExInitializeLookasideListEx 는 void 가 아닌 NTSTATUS 를 반환.
        NTSTATUS status = ExInitializeLookasideListEx(
            &list_, nullptr, nullptr, NonPagedPoolNx, 0, blockSize, tag, 0);
        if (NT_SUCCESS(status)) {
            initialized_ = true;
        }
        return status;
    }

    ~LookasideList() {
        if (initialized_) {
            ExDeleteLookasideListEx(&list_);
            initialized_ = false;
        }
    }

    LookasideList(const LookasideList&) = delete;
    LookasideList& operator=(const LookasideList&) = delete;

    // 블록 할당/반납. 할당 실패 시 nullptr.
    PVOID Allocate() {
        if (!initialized_) return nullptr;
        return ExAllocateFromLookasideListEx(&list_);
    }
    void Free(PVOID block) {
        if (initialized_ && block != nullptr) {
            ExFreeToLookasideListEx(&list_, block);
        }
    }

    bool valid() const { return initialized_; }

private:
    LOOKASIDE_LIST_EX list_;
    bool initialized_;
};

// ── 2) 프로세스/스레드/이미지 알림 루틴 등록 가드 ──────────────────────────
// 각 Ps*Register 는 등록 시 콜백 함수를 넘기고, 해제는 Unregister 로 한다.
// 템플릿 대신 유형별 명시 가드로 둔다(함수 시그니처가 각기 다름).

class ProcessNotifyGuard {
public:
    ProcessNotifyGuard() : routine_(nullptr), registered_(false) {}

    NTSTATUS Register(PCREATE_PROCESS_NOTIFY_ROUTINE_EX routine) {
        if (registered_) return STATUS_ALREADY_REGISTERED;
        NTSTATUS status = PsSetCreateProcessNotifyRoutineEx2(
            PsCreateProcessNotifySubsystems, (PVOID)routine, FALSE);
        if (NT_SUCCESS(status)) {
            routine_ = routine;
            registered_ = true;
        }
        return status;
    }
    // 멱등 해제(여러 번 호출해도 안전). 소멸자와 명시 정리에서 공통 사용.
    void Unregister() {
        if (registered_ && routine_ != nullptr) {
            PsSetCreateProcessNotifyRoutineEx2(
                PsCreateProcessNotifySubsystems, (PVOID)routine_, TRUE);
            registered_ = false;
        }
    }
    ~ProcessNotifyGuard() { Unregister(); }
    ProcessNotifyGuard(const ProcessNotifyGuard&) = delete;
    ProcessNotifyGuard& operator=(const ProcessNotifyGuard&) = delete;
    bool valid() const { return registered_; }

private:
    PCREATE_PROCESS_NOTIFY_ROUTINE_EX routine_;
    bool registered_;
};

class ThreadNotifyGuard {
public:
    ThreadNotifyGuard() : routine_(nullptr), registered_(false) {}

    NTSTATUS Register(PCREATE_THREAD_NOTIFY_ROUTINE routine) {
        if (registered_) return STATUS_ALREADY_REGISTERED;
        NTSTATUS status = PsSetCreateThreadNotifyRoutineEx(
            PsCreateThreadNotifySubsystems, (PVOID)routine);
        if (NT_SUCCESS(status)) {
            routine_ = routine;
            registered_ = true;
        }
        return status;
    }
    void Unregister() {
        if (registered_ && routine_ != nullptr) {
            PsRemoveCreateThreadNotifyRoutine((PCREATE_THREAD_NOTIFY_ROUTINE)routine_);
            registered_ = false;
        }
    }
    ~ThreadNotifyGuard() { Unregister(); }
    ThreadNotifyGuard(const ThreadNotifyGuard&) = delete;
    ThreadNotifyGuard& operator=(const ThreadNotifyGuard&) = delete;
    bool valid() const { return registered_; }

private:
    PCREATE_THREAD_NOTIFY_ROUTINE routine_;
    bool registered_;
};

class ImageNotifyGuard {
public:
    ImageNotifyGuard() : routine_(nullptr), registered_(false) {}

    NTSTATUS Register(PLOAD_IMAGE_NOTIFY_ROUTINE routine) {
        if (registered_) return STATUS_ALREADY_REGISTERED;
        // 플래그 0: 기본 등록. IMAGE_INFO_EX 는 ExtendedInfoPresent 비트로 런타임 판별한다.
        NTSTATUS status = PsSetLoadImageNotifyRoutineEx(
            (PLOAD_IMAGE_NOTIFY_ROUTINE)routine, 0);
        if (NT_SUCCESS(status)) {
            routine_ = routine;
            registered_ = true;
        }
        return status;
    }
    void Unregister() {
        if (registered_ && routine_ != nullptr) {
            PsRemoveLoadImageNotifyRoutine((PLOAD_IMAGE_NOTIFY_ROUTINE)routine_);
            registered_ = false;
        }
    }
    ~ImageNotifyGuard() { Unregister(); }
    ImageNotifyGuard(const ImageNotifyGuard&) = delete;
    ImageNotifyGuard& operator=(const ImageNotifyGuard&) = delete;
    bool valid() const { return registered_; }

private:
    PLOAD_IMAGE_NOTIFY_ROUTINE routine_;
    bool registered_;
};

// ── 3) 레지스트리 콜백 등록 가드(CmRegisterCallbackEx) ─────────────────────
class RegistryCallbackGuard {
public:
    RegistryCallbackGuard() : registered_(false) { cookie_.QuadPart = 0; }

    // CmRegisterCallbackEx 의 세 번째 인자는 문서상 DRIVER_OBJECT 다(디바이스 객체가 아님).
    NTSTATUS Register(PEX_CALLBACK_FUNCTION callback, PVOID context,
                      PDRIVER_OBJECT driverObject) {
        if (registered_) return STATUS_ALREADY_REGISTERED;
        if (driverObject == nullptr) return STATUS_INVALID_PARAMETER;  // 에러 처리
        UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"389999");  // 고유 altitude
        NTSTATUS status = CmRegisterCallbackEx(
            callback, &altitude, driverObject, context, &cookie_, nullptr);
        if (NT_SUCCESS(status)) {
            registered_ = true;
        }
        return status;
    }
    void Unregister() {
        if (registered_) {
            CmUnRegisterCallback(cookie_);
            registered_ = false;
        }
    }
    ~RegistryCallbackGuard() { Unregister(); }
    RegistryCallbackGuard(const RegistryCallbackGuard&) = delete;
    RegistryCallbackGuard& operator=(const RegistryCallbackGuard&) = delete;
    bool valid() const { return registered_; }

    // CmCallbackGetKeyObjectIDEx 등에 넘길 등록 쿠키 포인터.
    LARGE_INTEGER* cookie() { return &cookie_; }

private:
    LARGE_INTEGER cookie_;
    bool registered_;
};

// ── 4) ObRegisterCallbacks 등록 가드 ───────────────────────────────────────
class ObCallbackGuard {
public:
    ObCallbackGuard() : handle_(nullptr) {}

    NTSTATUS Register(POB_CALLBACK_REGISTRATION reg) {
        if (handle_ != nullptr) return STATUS_ALREADY_REGISTERED;
        return ObRegisterCallbacks(reg, &handle_);
    }
    void Unregister() {
        if (handle_ != nullptr) {
            ObUnRegisterCallbacks(handle_);
            handle_ = nullptr;
        }
    }
    ~ObCallbackGuard() { Unregister(); }
    ObCallbackGuard(const ObCallbackGuard&) = delete;
    ObCallbackGuard& operator=(const ObCallbackGuard&) = delete;
    bool valid() const { return handle_ != nullptr; }

private:
    PVOID handle_;  // Ob 등록 핸들(RAII 내부 소유. 외부로 유출 안 함)
};

// ── 5) FLT 통신 서버 포트 가드 ─────────────────────────────────────────────
class FltPortGuard {
public:
    FltPortGuard() : port_(nullptr) {}

    void Attach(PFLT_PORT port) { port_ = port; }  // 생성은 comm_port 에서 수행
    void Close() {
        if (port_ != nullptr) {
            FltCloseCommunicationPort(port_);
            port_ = nullptr;
        }
    }
    ~FltPortGuard() { Close(); }
    FltPortGuard(const FltPortGuard&) = delete;
    FltPortGuard& operator=(const FltPortGuard&) = delete;
    PFLT_PORT get() const { return port_; }
    bool valid() const { return port_ != nullptr; }

private:
    PFLT_PORT port_;
};

// ── 6) 범용 스핀락 가드(IRQL <= DISPATCH_LEVEL) ────────────────────────────
class SpinLock {
public:
    // KSPIN_LOCK 은 ULONG_PTR 이고 KeInitializeSpinLock 은 0 설정과 동치다. 전역 객체가
    // 동적 초기화(.CRT 섹션) 없이 상수 초기화되도록 constexpr 로 둔다(커널엔 CRT 가 없다).
    constexpr SpinLock() noexcept : lock_(0) {}
    KSPIN_LOCK* raw() { return &lock_; }
    SpinLock(const SpinLock&) = delete;
    SpinLock& operator=(const SpinLock&) = delete;
private:
    KSPIN_LOCK lock_;
};

class ScopedSpinLock {
public:
    explicit ScopedSpinLock(SpinLock& lock) : lock_(lock) {
        KeAcquireSpinLock(lock_.raw(), &oldIrql_);
    }
    ~ScopedSpinLock() {
        KeReleaseSpinLock(lock_.raw(), oldIrql_);
    }
    ScopedSpinLock(const ScopedSpinLock&) = delete;
    ScopedSpinLock& operator=(const ScopedSpinLock&) = delete;
private:
    SpinLock& lock_;
    KIRQL oldIrql_;
};

}  // namespace pawprint
