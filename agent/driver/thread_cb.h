// thread_cb.h
// 원격 스레드 생성 알림(PsSetCreateThreadNotifyRoutineEx) 등록/콜백.
// + 자식 프로세스 초기 스레드 억제 테이블(PAW-B-0005 노이즈 제거).
#pragma once
#include <ntifs.h>
#include "kernel_raii.h"

namespace pawprint {

// 프로세스 생성 콜백이 남기고 초기 스레드 콜백이 소비하는 대기표 1건.
struct InitialThreadEntry {
    ULONG    pid = 0;         // 0 이면 빈 슬롯
    LONGLONG markedAt = 0;    // KeQuerySystemTimePrecise(100ns UTC)
};

// 초기 스레드 대기표 테이블. 고정 크기 링(가장 오래된 슬롯 덮어씀)이라 누수가 없고,
// 항목은 MAX_AGE 가 지나면 무효로 본다(생성 중 실패해 종료 알림이 안 오는 경우 대비).
struct InitialThreadTable {
    static const ULONG    CAPACITY = 64;
    static const LONGLONG MAX_AGE_100NS = 10LL * 10000000LL;  // 10초

    SpinLock           lock;
    ULONG              next = 0;
    InitialThreadEntry entries[CAPACITY];
};

NTSTATUS PawRegisterThreadCallbacks();

// 프로세스 생성 콜백에서 호출: 이 pid 의 다음 스레드 생성 1건은 초기 스레드이므로 억제한다.
void PawMarkInitialThreadPending(HANDLE pid);

// 프로세스 종료 콜백에서 호출: 남아 있는 대기표를 제거(PID 재사용 시 오억제 방지).
void PawClearInitialThreadPending(HANDLE pid);

}  // namespace pawprint
