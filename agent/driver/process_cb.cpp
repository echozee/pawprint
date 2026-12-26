// process_cb.cpp
// PsSetCreateProcessNotifyRoutineEx2 콜백 구현.
// 프로세스 생성: pid, ppid, 이미지, 커맨드라인, 세션, process_guid 수집.
// 프로세스 종료: pid + 종료 시각(exit code 는 가용 시).
#include "process_cb.h"
#include "thread_cb.h"
#include "driver_entry.h"
#include <ntstrsafe.h>

// PsGetProcessSessionId 는 ntoskrnl 이 export 하지만 WDK 공개 헤더에 선언이 없다.
// 링크는 ntoskrnl.lib 로 해결되므로 프로토타입만 직접 선언한다.
EXTERN_C NTKERNELAPI ULONG NTAPI PsGetProcessSessionId(_In_ PEPROCESS Process);

namespace pawprint {

// GUID 를 "{XXXXXXXX-XXXX-...}" WCHAR 문자열로 포맷(버퍼 크기 체크 포함).
static void FormatGuid(const GUID* guid, WCHAR* dest, ULONG destWchars) {
    if (dest == nullptr || destWchars < PAW_GUID_WCHARS || guid == nullptr) {
        if (dest && destWchars > 0) dest[0] = L'\0';
        return;
    }
    // RtlStringCchPrintfW 로 안전 포맷.
    RtlStringCchPrintfW(
        dest, destWchars,
        L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
        guid->Data1, guid->Data2, guid->Data3,
        guid->Data4[0], guid->Data4[1], guid->Data4[2], guid->Data4[3],
        guid->Data4[4], guid->Data4[5], guid->Data4[6], guid->Data4[7]);
}

// 새 process_guid 생성. 실패 시 0 GUID.
static void NewProcessGuid(WCHAR* dest, ULONG destWchars) {
    GUID guid;
    NTSTATUS status = ExUuidCreate(&guid);
    if (!NT_SUCCESS(status)) {
        RtlZeroMemory(&guid, sizeof(guid));  // 에러 처리: 0 GUID 폴백
    }
    FormatGuid(&guid, dest, destWchars);
}

// 프로세스 생성/종료 알림 콜백.
static void ProcessNotifyRoutine(PEPROCESS process, HANDLE processId,
                                 PPS_CREATE_NOTIFY_INFO createInfo) {
    // 초기 스레드 억제 대기표는 레코드 할당 성공 여부와 무관하게 먼저 갱신한다.
    // (생성: 곧이어 같은 스레드에서 올 초기 스레드 알림 1건을 건너뛰게 함 / 종료: 잔여 대기표 제거)
    if (createInfo != nullptr) {
        PawMarkInitialThreadPending(processId);
    } else {
        PawClearInitialThreadPending(processId);
    }

    // 레코드는 스택에 두기엔 크므로(수 KB) 비페이지드 풀에서 할당.
    PAW_EVENT_RECORD* rec = reinterpret_cast<PAW_EVENT_RECORD*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(PAW_EVENT_RECORD), 'PwaP'));
    if (rec == nullptr) {
        return;  // 에러 처리: 할당 실패 시 조용히 드롭(이벤트 1건 손실)
    }

    bool truncated = false;

    if (createInfo != nullptr) {
        // ── 프로세스 생성 ──
        PawInitRecord(rec, PawEvtProcessCreate);
        rec->header.pid = HandleToUlong(processId);
        rec->header.ppid = HandleToUlong(createInfo->ParentProcessId);

        // process_guid 신규 발급(PID 재사용 무관 계보 추적).
        NewProcessGuid(rec->header.processGuid, PAW_GUID_WCHARS);

        // 이미지 경로.
        PawCopyUnicodeToBuffer(createInfo->ImageFileName, rec->header.imagePath,
                               PAW_MAX_PATH_WCHARS, &truncated);
        // 커맨드라인.
        PawCopyUnicodeToBuffer(createInfo->CommandLine, rec->header.commandLine,
                               PAW_MAX_CMDLINE_WCHARS, &truncated);

        // 세션 ID(PsGetProcessSessionId 는 항상 유효한 커널 API).
        rec->header.sessionId = PsGetProcessSessionId(process);

        // v2: 부모 이미지 경로(부모가 이미 종료됐으면 빈 값 → 서비스 캐시가 보완).
        PawFillProcessImageByPid(createInfo->ParentProcessId, rec->header.parentImagePath,
                                 PAW_MAX_PATH_WCHARS, &truncated);
        // v2: 사용자 SID + 무결성 레벨(기본 토큰에서. 신뢰 뿌리는 커널이므로 서비스 조회보다 우선).
        PawFillProcessUserSid(process, rec->header.userSid, PAW_MAX_SID_WCHARS, &truncated);
        rec->header.integrityLevel = PawQueryProcessIntegrityLevel(process);

        if (truncated) {
            rec->header.flags |= PAW_FLAG_TRUNCATED;
        }
    } else {
        // ── 프로세스 종료 ──
        PawInitRecord(rec, PawEvtProcessTerminate);
        rec->header.pid = HandleToUlong(processId);
        // 종료 코드는 여기서 직접 얻기 어려워 서비스/후속 조회에 맡긴다(0 기본).
        rec->u.processTerminate.exitCode = 0;
    }

    PawEmit(rec);
    ExFreePoolWithTag(rec, 'PwaP');
}

NTSTATUS PawRegisterProcessCallbacks() {
    // 전역 컨텍스트의 RAII 가드로 등록(언로드 시 자동 해제).
    return PawCtx()->processGuard.Register(
        reinterpret_cast<PCREATE_PROCESS_NOTIFY_ROUTINE_EX>(&ProcessNotifyRoutine));
}

}  // namespace pawprint
