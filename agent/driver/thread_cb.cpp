// thread_cb.cpp
// PsSetCreateThreadNotifyRoutineEx 콜백. 원격 스레드(생성자 pid != 대상 pid) 탐지.
//
// 노이즈 억제: 자식 프로세스의 초기 스레드는 부모(생성자) 컨텍스트에서 만들어지므로
// creator != target 이지만 원격 스레드가 아니다(정상 프로세스 생성). 커널은 초기 스레드를
// 삽입할 때 프로세스 생성 알림 → 스레드 생성 알림 순으로, 같은 스레드에서 연속 호출하므로
// 프로세스 콜백이 남긴 대기표를 스레드 콜백이 1회 소비해 그 한 건만 건너뛴다.
// 두 번째 이후 스레드(프로세스 할로잉의 CreateRemoteThread 등)는 그대로 보고된다.
#include "thread_cb.h"
#include "driver_entry.h"

namespace pawprint {

// 대상 프로세스 이미지 경로를 얻는다(가용 시). 실패해도 치명적 아님.
// 구현은 driver_entry.cpp 의 PawFillProcessImageByPid(프로세스 콜백과 공용).
static void FillTargetImage(HANDLE targetPid, WCHAR* dest, ULONG destWchars) {
    bool truncated = false;
    PawFillProcessImageByPid(targetPid, dest, destWchars, &truncated);
}

// ── 초기 스레드 대기표 테이블 ──────────────────────────────────────────────
// 모든 접근은 스핀락 아래(DISPATCH_LEVEL)이므로 페이지 가능 메모리를 만지지 않는다.

void PawMarkInitialThreadPending(HANDLE pid) {
    PawDriverContext* ctx = PawCtx();
    if (ctx == nullptr || pid == nullptr) {
        return;  // 에러 처리: 컨텍스트 미생성 또는 잘못된 pid
    }
    const ULONG pidValue = HandleToUlong(pid);

    LARGE_INTEGER now;
    KeQuerySystemTimePrecise(&now);

    InitialThreadTable& table = ctx->initialThreads;
    ScopedSpinLock guard(table.lock);

    // 같은 pid 가 이미 대기 중이면(이론상 불가, 방어적) 시각만 갱신.
    for (ULONG i = 0; i < InitialThreadTable::CAPACITY; ++i) {
        if (table.entries[i].pid == pidValue) {
            table.entries[i].markedAt = now.QuadPart;
            return;
        }
    }
    // 링 방식: 가장 오래된 슬롯을 덮어쓴다(버퍼 크기 체크 = 모듈로).
    const ULONG slot = table.next % InitialThreadTable::CAPACITY;
    table.next = (table.next + 1) % InitialThreadTable::CAPACITY;
    table.entries[slot].pid = pidValue;
    table.entries[slot].markedAt = now.QuadPart;
}

void PawClearInitialThreadPending(HANDLE pid) {
    PawDriverContext* ctx = PawCtx();
    if (ctx == nullptr || pid == nullptr) {
        return;  // 에러 처리
    }
    const ULONG pidValue = HandleToUlong(pid);

    InitialThreadTable& table = ctx->initialThreads;
    ScopedSpinLock guard(table.lock);
    for (ULONG i = 0; i < InitialThreadTable::CAPACITY; ++i) {
        if (table.entries[i].pid == pidValue) {
            table.entries[i].pid = 0;
            table.entries[i].markedAt = 0;
        }
    }
}

// 대기표가 있고 아직 유효(MAX_AGE 이내)하면 소비하고 true. 오래된 항목은 버리고 false.
static bool ConsumeInitialThreadPending(HANDLE pid) {
    PawDriverContext* ctx = PawCtx();
    if (ctx == nullptr || pid == nullptr) {
        return false;  // 에러 처리: 억제 불가 → 보고 쪽으로 보수적 처리
    }
    const ULONG pidValue = HandleToUlong(pid);

    LARGE_INTEGER now;
    KeQuerySystemTimePrecise(&now);

    InitialThreadTable& table = ctx->initialThreads;
    ScopedSpinLock guard(table.lock);
    for (ULONG i = 0; i < InitialThreadTable::CAPACITY; ++i) {
        if (table.entries[i].pid != pidValue) continue;

        const LONGLONG age = now.QuadPart - table.entries[i].markedAt;
        table.entries[i].pid = 0;
        table.entries[i].markedAt = 0;
        return (age >= 0 && age <= InitialThreadTable::MAX_AGE_100NS);
    }
    return false;
}

// ── 스레드 생성 콜백 ───────────────────────────────────────────────────────

static void ThreadNotifyRoutine(HANDLE processId, HANDLE threadId, BOOLEAN create) {
    if (!create) {
        return;  // 생성 이벤트만 수집(스레드 종료는 저신호)
    }

    // 현재 실행 중(스레드를 만든) 프로세스 = creator.
    HANDLE creatorPid = PsGetCurrentProcessId();

    // 원격 스레드 판정: creator != target.
    bool isRemote = (creatorPid != processId);
    if (!isRemote) {
        return;  // 자기 자신 스레드 생성은 노이즈 → 스킵(저신호)
    }

    // 자식 프로세스의 초기 스레드(프로세스 생성 직후 첫 스레드)는 원격 스레드가 아님 → 1회 스킵.
    if (ConsumeInitialThreadPending(processId)) {
        return;
    }

    PAW_EVENT_RECORD* rec = reinterpret_cast<PAW_EVENT_RECORD*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(PAW_EVENT_RECORD), 'TwaP'));
    if (rec == nullptr) {
        return;
    }

    PawInitRecord(rec, PawEvtThreadCreate);
    rec->header.flags |= PAW_FLAG_REMOTE_THREAD;
    rec->header.pid = HandleToUlong(creatorPid);

    rec->u.threadCreate.sourcePid = HandleToUlong(creatorPid);
    rec->u.threadCreate.targetPid = HandleToUlong(processId);
    rec->u.threadCreate.newThreadId = HandleToUlong(threadId);
    rec->u.threadCreate.startAddress = 0;  // 시작 주소는 Ex 콜백 컨텍스트 밖이라 생략

    FillTargetImage(processId, rec->u.threadCreate.targetImagePath, PAW_MAX_PATH_WCHARS);

    PawEmit(rec);
    ExFreePoolWithTag(rec, 'TwaP');
}

NTSTATUS PawRegisterThreadCallbacks() {
    return PawCtx()->threadGuard.Register(
        reinterpret_cast<PCREATE_THREAD_NOTIFY_ROUTINE>(&ThreadNotifyRoutine));
}

}  // namespace pawprint
