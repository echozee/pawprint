// minifilter.cpp
// FltRegisterFilter 기반 파일 미니필터.
//  - Create/Write/SetInformation(delete/rename) 수집.
//  - Pre-Create 거부 훅: DENY_FILE 목록(실행/삭제 차단)에 걸리면 접근 거부.
#include "minifilter.h"
#include "driver_entry.h"

#include <ntstrsafe.h>

namespace pawprint {

// 간단한 거부 목록(명령으로 채워짐). 고정 슬롯 + 푸시락 보호.
// 스핀락을 쓰지 않는 이유: IsDenied 가 비교하는 FltGetFileNameInformation 의 Name 버퍼는
// 필터 매니저가 페이지드 풀에 두므로, 스핀락(DISPATCH_LEVEL) 아래에서 읽으면 페이지 아웃 시
// 0xD1 버그체크다. 호출자(PreCreate/명령 포트)는 모두 PASSIVE_LEVEL 이라 푸시락(APC_LEVEL)이 맞다.
#define PAW_DENY_MAX 32
struct DenyList {
    EX_PUSH_LOCK lock;  // 0 초기화 = FltInitializePushLock 과 동치(전역 생성자 없음)
    WCHAR entries[PAW_DENY_MAX][PAW_MAX_PATH_WCHARS];
    ULONG count = 0;
};
static DenyList g_denyList;

// 공개: comm_port 가 DENY_FILE 명령 처리 시 경로를 추가한다(PASSIVE_LEVEL).
NTSTATUS PawMinifilterAddDeny(const WCHAR* path) {
    if (path == nullptr) return STATUS_INVALID_PARAMETER;
    if (KeGetCurrentIrql() > APC_LEVEL) return STATUS_INVALID_LEVEL;  // 에러 처리: IRQL 계약
    FltAcquirePushLockExclusive(&g_denyList.lock);
    NTSTATUS status = STATUS_SUCCESS;
    if (g_denyList.count >= PAW_DENY_MAX) {
        status = STATUS_INSUFFICIENT_RESOURCES;  // 버퍼 크기 체크
    } else {
        status = RtlStringCchCopyW(g_denyList.entries[g_denyList.count], PAW_MAX_PATH_WCHARS, path);
        if (NT_SUCCESS(status)) {
            g_denyList.count++;
        } else {
            g_denyList.entries[g_denyList.count][0] = L'\0';  // 잘린 항목은 등록하지 않음
        }
    }
    FltReleasePushLock(&g_denyList.lock);
    return status;
}

// 경로가 거부 목록에 있는지 검사(대소문자 무시, 접미 일치). IRQL <= APC_LEVEL.
static bool IsDenied(PCUNICODE_STRING fullPath) {
    if (fullPath == nullptr || fullPath->Buffer == nullptr) return false;
    if (g_denyList.count == 0) return false;  // 빠른 경로(락 없이 읽어도 안전한 카운터 힌트)
    bool denied = false;
    FltAcquirePushLockShared(&g_denyList.lock);
    for (ULONG i = 0; i < g_denyList.count && !denied; ++i) {
        UNICODE_STRING entry;
        RtlInitUnicodeString(&entry, g_denyList.entries[i]);
        if (entry.Length == 0) continue;
        if (fullPath->Length >= entry.Length) {
            USHORT offsetBytes = fullPath->Length - entry.Length;
            UNICODE_STRING tail;
            tail.Buffer = (PWCH)((PUCHAR)fullPath->Buffer + offsetBytes);
            tail.Length = entry.Length;
            tail.MaximumLength = entry.Length;
            if (RtlEqualUnicodeString(&tail, &entry, TRUE)) {
                denied = true;
            }
        }
    }
    FltReleasePushLock(&g_denyList.lock);
    return denied;
}

// 파일 이름 정보를 얻어 레코드에 담는 공통 함수.
static NTSTATUS EmitFileEvent(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS fltObjects,
                              PAW_FILE_OP op) {
    UNREFERENCED_PARAMETER(fltObjects);

    PFLT_FILE_NAME_INFORMATION nameInfo = nullptr;
    NTSTATUS status = FltGetFileNameInformation(
        data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(status) || nameInfo == nullptr) {
        return status;  // 이름 조회 실패 시 생략
    }
    FltParseFileNameInformation(nameInfo);

    PAW_EVENT_RECORD* rec = reinterpret_cast<PAW_EVENT_RECORD*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(PAW_EVENT_RECORD), 'FwaP'));
    if (rec != nullptr) {
        PawInitRecord(rec, PawEvtFileEvent);
        rec->header.pid = HandleToUlong(PsGetCurrentProcessId());
        rec->u.fileEvent.fileOperation = (unsigned int)op;
        bool trunc = false;
        PawCopyUnicodeToBuffer(&nameInfo->Name, rec->u.fileEvent.filePath,
                               PAW_MAX_PATH_WCHARS, &trunc);
        if (trunc) rec->header.flags |= PAW_FLAG_TRUNCATED;
        PawEmit(rec);
        ExFreePoolWithTag(rec, 'FwaP');
    }

    FltReleaseFileNameInformation(nameInfo);
    return STATUS_SUCCESS;
}

// ── Pre-Create: 거부 훅 + 생성 수집 ────────────────────────────────────────
static FLT_PREOP_CALLBACK_STATUS PreCreate(PFLT_CALLBACK_DATA data,
                                           PCFLT_RELATED_OBJECTS fltObjects,
                                           PVOID* completionContext) {
    UNREFERENCED_PARAMETER(fltObjects);
    UNREFERENCED_PARAMETER(completionContext);

    // 거부 목록이 비어 있으면(기본 상태) 모든 열기마다 정규화 이름 조회를 하지 않는다(성능).
    if (g_denyList.count == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // 거부 목록 검사(실행/삭제 차단). 이름 조회 후 접미 일치하면 ACCESS_DENIED.
    PFLT_FILE_NAME_INFORMATION nameInfo = nullptr;
    NTSTATUS status = FltGetFileNameInformation(
        data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (NT_SUCCESS(status) && nameInfo != nullptr) {
        FltParseFileNameInformation(nameInfo);
        if (IsDenied(&nameInfo->Name)) {
            FltReleaseFileNameInformation(nameInfo);
            data->IoStatus.Status = STATUS_ACCESS_DENIED;
            data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;  // 접근 거부로 완료
        }
        FltReleaseFileNameInformation(nameInfo);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

// ── Post-Create: 생성/열기 수집 ────────────────────────────────────────────
static FLT_POSTOP_CALLBACK_STATUS PostCreate(PFLT_CALLBACK_DATA data,
                                             PCFLT_RELATED_OBJECTS fltObjects,
                                             PVOID completionContext,
                                             FLT_POST_OPERATION_FLAGS flags) {
    UNREFERENCED_PARAMETER(completionContext);
    if (flags & FLTFL_POST_OPERATION_DRAINING) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    // STATUS_REPARSE(0x104) 는 성공 코드라 NT_SUCCESS 를 통과하지만 파일이 열린 것이 아니다.
    if (!NT_SUCCESS(data->IoStatus.Status) || data->IoStatus.Status == STATUS_REPARSE) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    // 요청 disposition 이 아니라 실제 결과(IoStatus.Information)로 "새로 만들어졌는지" 판정한다.
    // (FILE_OVERWRITE_IF 로 기존 파일을 연 경우를 생성으로 오기록하지 않고, FILE_OPEN_IF 가
    //  실제로 생성한 경우를 놓치지 않는다.)
    const ULONG_PTR result = data->IoStatus.Information;
    if (result == FILE_CREATED || result == FILE_SUPERSEDED || result == FILE_OVERWRITTEN) {
        EmitFileEvent(data, fltObjects, PawFileCreate);
    }
    return FLT_POSTOP_FINISHED_PROCESSING;
}

// ── Pre-Write: 쓰기 수집(집계는 서비스에서) ────────────────────────────────
static FLT_PREOP_CALLBACK_STATUS PreWrite(PFLT_CALLBACK_DATA data,
                                          PCFLT_RELATED_OBJECTS fltObjects,
                                          PVOID* completionContext) {
    UNREFERENCED_PARAMETER(completionContext);
    // 페이징 I/O(Mm 이 락을 쥔 채 내려오는 쓰기)에서 이름 조회를 하면 교착/페이지 폴트 위험이
    // 있고, FltGetFileNameInformation 은 IRQL <= APC_LEVEL 을 요구한다. 둘 다 건너뛴다.
    if (FlagOn(data->Iopb->IrpFlags, IRP_PAGING_IO) || KeGetCurrentIrql() > APC_LEVEL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    EmitFileEvent(data, fltObjects, PawFileWrite);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

// ── Pre-SetInformation: 삭제/이름변경 수집 ─────────────────────────────────
static FLT_PREOP_CALLBACK_STATUS PreSetInfo(PFLT_CALLBACK_DATA data,
                                            PCFLT_RELATED_OBJECTS fltObjects,
                                            PVOID* completionContext) {
    UNREFERENCED_PARAMETER(completionContext);
    FILE_INFORMATION_CLASS infoClass =
        data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (infoClass == FileDispositionInformation ||
        infoClass == FileDispositionInformationEx) {
        EmitFileEvent(data, fltObjects, PawFileDelete);
    } else if (infoClass == FileRenameInformation ||
               infoClass == FileRenameInformationEx) {
        EmitFileEvent(data, fltObjects, PawFileRename);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

// ── 인스턴스 콜백 ──────────────────────────────────────────────────────────
static NTSTATUS InstanceSetup(PCFLT_RELATED_OBJECTS fltObjects,
                              FLT_INSTANCE_SETUP_FLAGS flags,
                              DEVICE_TYPE volumeDeviceType,
                              FLT_FILESYSTEM_TYPE volumeFilesystemType) {
    UNREFERENCED_PARAMETER(fltObjects);
    UNREFERENCED_PARAMETER(flags);
    UNREFERENCED_PARAMETER(volumeDeviceType);
    UNREFERENCED_PARAMETER(volumeFilesystemType);
    return STATUS_SUCCESS;  // 모든 볼륨에 붙는다
}

static NTSTATUS InstanceQueryTeardown(PCFLT_RELATED_OBJECTS fltObjects,
                                      FLT_INSTANCE_QUERY_TEARDOWN_FLAGS flags) {
    UNREFERENCED_PARAMETER(fltObjects);
    UNREFERENCED_PARAMETER(flags);
    return STATUS_SUCCESS;
}

// 연산 콜백 등록 테이블.
static const FLT_OPERATION_REGISTRATION s_callbacks[] = {
    { IRP_MJ_CREATE, 0, PreCreate, PostCreate },
    { IRP_MJ_WRITE, 0, PreWrite, nullptr },
    { IRP_MJ_SET_INFORMATION, 0, PreSetInfo, nullptr },
    { IRP_MJ_OPERATION_END }
};

// 미니필터 등록 구조체(통신 포트는 comm_port 에서 별도 생성).
// 지정하지 않은 뒤쪽 콜백(GenerateFileName/Normalize/Transaction/Section 등)은
// aggregate 초기화 규칙에 따라 0(=미사용)으로 채워진다.
static const FLT_REGISTRATION s_filterRegistration = {
    sizeof(FLT_REGISTRATION),  // Size
    FLT_REGISTRATION_VERSION,  // Version
    0,                         // Flags
    nullptr,                   // ContextRegistration
    s_callbacks,               // OperationRegistration
    PawFilterUnload,           // FilterUnloadCallback
    InstanceSetup,             // InstanceSetupCallback
    InstanceQueryTeardown,     // InstanceQueryTeardownCallback
    nullptr,                   // InstanceTeardownStart
    nullptr,                   // InstanceTeardownComplete
    // 이후 필드는 0 으로 자동 초기화.
};

NTSTATUS PawRegisterMinifilter(PDRIVER_OBJECT driverObject) {
    PawDriverContext* ctx = PawCtx();
    FltInitializePushLock(&g_denyList.lock);  // 명시 초기화(0 과 동치이지만 계약을 따른다)
    NTSTATUS status = FltRegisterFilter(driverObject, &s_filterRegistration, &ctx->filter);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = FltStartFiltering(ctx->filter);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(ctx->filter);
        ctx->filter = nullptr;
        return status;
    }
    return STATUS_SUCCESS;
}

void PawUnregisterMinifilter() {
    PawDriverContext* ctx = PawCtx();
    if (ctx->filter != nullptr) {
        FltUnregisterFilter(ctx->filter);
        ctx->filter = nullptr;
    }
}

}  // namespace pawprint
