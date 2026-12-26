// comm_port.cpp
// FltCreateCommunicationPort 기반 이벤트/명령 포트.
//  - 이벤트 포트: 서비스가 PawReqGetRingHandles 요청 → 공유 섹션/통지 이벤트 핸들을 반환.
//  - 명령 포트: 서비스가 PAW_COMMAND_MSG 전송 → PawDispatchCommand 로 디스패치, reply 반환.
#include "comm_port.h"
#include "driver_entry.h"
#include "wfp.h"
#include "minifilter.h"

// ntoskrnl 이 export 하지만 공개 WDK 헤더에 선언이 없는 보호 프로세스 판별 API(링크는 ntoskrnl.lib).
EXTERN_C NTKERNELAPI BOOLEAN NTAPI PsIsProtectedProcess(_In_ PEPROCESS Process);
EXTERN_C NTKERNELAPI BOOLEAN NTAPI PsIsProtectedProcessLight(_In_ PEPROCESS Process);
// ZwQueryInformationProcess 는 ntddk.h 에만 선언돼 있어(ntifs.h 포함 구성에서는 없음) 직접 선언.
EXTERN_C NTSYSAPI NTSTATUS NTAPI ZwQueryInformationProcess(
    _In_ HANDLE ProcessHandle, _In_ PROCESSINFOCLASS ProcessInformationClass,
    _Out_writes_bytes_(ProcessInformationLength) PVOID ProcessInformation,
    _In_ ULONG ProcessInformationLength, _Out_opt_ PULONG ReturnLength);

namespace pawprint {

// 연결 콜백: 서비스가 FilterConnectCommunicationPort 로 연결할 때 호출.
static NTSTATUS EventPortConnect(PFLT_PORT clientPort, PVOID serverCookie,
                                 PVOID connectionContext, ULONG sizeOfContext,
                                 PVOID* connectionPortCookie) {
    UNREFERENCED_PARAMETER(serverCookie);
    UNREFERENCED_PARAMETER(connectionContext);
    UNREFERENCED_PARAMETER(sizeOfContext);
    if (connectionPortCookie) *connectionPortCookie = nullptr;  // 필터 매니저가 그대로 보관·전달
    // 단일 서비스만 허용. 이미 연결돼 있으면 거부.
    if (PawCtx()->clientEventPort != nullptr) {
        return STATUS_CONNECTION_COUNT_LIMIT;
    }
    PawCtx()->clientEventPort = clientPort;
    return STATUS_SUCCESS;
}

static void EventPortDisconnect(PVOID connectionCookie) {
    UNREFERENCED_PARAMETER(connectionCookie);
    PawCtx()->clientEventPort = nullptr;
}

// 이벤트 포트 메시지: 핸들 획득 요청 처리.
static NTSTATUS EventPortMessage(PVOID portCookie, PVOID inputBuffer, ULONG inputSize,
                                 PVOID outputBuffer, ULONG outputSize, PULONG returnSize) {
    UNREFERENCED_PARAMETER(portCookie);
    if (returnSize) *returnSize = 0;

    // 입력/출력 버퍼 크기 명시적 체크.
    if (inputBuffer == nullptr || inputSize < sizeof(PAW_PORT_REQUEST_MSG)) {
        return STATUS_INVALID_PARAMETER;
    }
    PAW_PORT_REQUEST_MSG req = {};
    // 유저 버퍼 접근은 try/except 로 보호.
    __try {
        RtlCopyMemory(&req, inputBuffer, sizeof(req));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return STATUS_ACCESS_VIOLATION;
    }

    if (req.request != PawReqGetRingHandles) {
        return STATUS_NOT_SUPPORTED;
    }
    if (outputBuffer == nullptr || outputSize < sizeof(PAW_RING_HANDLES)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    // 현재 프로세스(연결한 서비스) 로 섹션/이벤트 핸들을 복제.
    HANDLE userProcess = ZwCurrentProcess();
    PAW_RING_HANDLES handles = {};
    HANDLE sectionDup = nullptr;
    HANDLE eventDup = nullptr;

    NTSTATUS status = PawCtx()->ring.DuplicateSectionHandleForUser(userProcess, &sectionDup);
    if (!NT_SUCCESS(status)) return status;
    status = PawCtx()->ring.DuplicateEventHandleForUser(userProcess, &eventDup);
    if (!NT_SUCCESS(status)) {
        ZwClose(sectionDup);  // 롤백
        return status;
    }

    handles.sectionHandle = sectionDup;
    handles.eventHandle = eventDup;
    handles.totalSize = PawCtx()->ring.TotalSize();
    handles.slotCount = PawCtx()->ring.SlotCount();

    __try {
        RtlCopyMemory(outputBuffer, &handles, sizeof(handles));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return STATUS_ACCESS_VIOLATION;
    }
    if (returnSize) *returnSize = sizeof(handles);
    return STATUS_SUCCESS;
}

// ── 명령 포트 ──────────────────────────────────────────────────────────────
static NTSTATUS CommandPortConnect(PFLT_PORT clientPort, PVOID serverCookie,
                                   PVOID connectionContext, ULONG sizeOfContext,
                                   PVOID* connectionPortCookie) {
    UNREFERENCED_PARAMETER(serverCookie);
    UNREFERENCED_PARAMETER(connectionContext);
    UNREFERENCED_PARAMETER(sizeOfContext);
    if (connectionPortCookie) *connectionPortCookie = nullptr;
    if (PawCtx()->clientCommandPort != nullptr) {
        return STATUS_CONNECTION_COUNT_LIMIT;
    }
    PawCtx()->clientCommandPort = clientPort;
    return STATUS_SUCCESS;
}

static void CommandPortDisconnect(PVOID connectionCookie) {
    UNREFERENCED_PARAMETER(connectionCookie);
    PawCtx()->clientCommandPort = nullptr;
}

static NTSTATUS CommandPortMessage(PVOID portCookie, PVOID inputBuffer, ULONG inputSize,
                                   PVOID outputBuffer, ULONG outputSize, PULONG returnSize) {
    UNREFERENCED_PARAMETER(portCookie);
    if (returnSize) *returnSize = 0;

    if (inputBuffer == nullptr || inputSize < sizeof(PAW_COMMAND_MSG)) {
        return STATUS_INVALID_PARAMETER;
    }
    // 입력 복사(try/except 보호).
    PAW_COMMAND_MSG msg = {};
    __try {
        RtlCopyMemory(&msg, inputBuffer, sizeof(msg));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return STATUS_ACCESS_VIOLATION;
    }

    PAW_COMMAND_REPLY reply = {};
    NTSTATUS status = PawDispatchCommand(&msg, &reply);

    if (outputBuffer != nullptr && outputSize >= sizeof(reply)) {
        __try {
            RtlCopyMemory(outputBuffer, &reply, sizeof(reply));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return STATUS_ACCESS_VIOLATION;
        }
        if (returnSize) *returnSize = sizeof(reply);
    }
    return status;
}

NTSTATUS PawDispatchCommand(const PAW_COMMAND_MSG* msg, PAW_COMMAND_REPLY* reply) {
    if (msg == nullptr || reply == nullptr) {
        return STATUS_INVALID_PARAMETER;
    }
    reply->status = 0;
    NTSTATUS status = STATUS_SUCCESS;

    switch (msg->command) {
        case PawCmdBlockNetwork:
            status = PawWfpSetNetworkBlock(true);
            break;
        case PawCmdUnblockNetwork:
            status = PawWfpSetNetworkBlock(false);
            break;
        case PawCmdIsolateHost:
            status = PawWfpSetIsolation(true);
            break;
        case PawCmdUnisolateHost:
            status = PawWfpSetIsolation(false);
            break;
        case PawCmdKillProcess: {
            // 유저모드 종료 실패 시 폴백. 대상 프로세스를 커널에서 종료.
            // 서비스는 OpenProcess(PROCESS_TERMINATE) 가 실패했을 때 이 경로로 오므로, 대상이
            // 보호 프로세스(PPL)·중요 프로세스(csrss/wininit/services/lsass 등)일 가능성이 높다.
            // 커널 모드 오픈은 그 보호를 우회하므로 그대로 종료하면 CRITICAL_PROCESS_DIED(0xEF)
            // 버그체크다. 따라서 System(4)/Idle(0)/자기 자신/보호/중요 프로세스는 거부한다.
            const ULONG selfPid = HandleToUlong(PsGetCurrentProcessId());
            if (msg->targetPid == 0 || msg->targetPid == 4 || msg->targetPid == selfPid) {
                status = STATUS_ACCESS_DENIED;
                break;
            }
            PEPROCESS proc = nullptr;
            status = PsLookupProcessByProcessId(ULongToHandle(msg->targetPid), &proc);
            if (NT_SUCCESS(status)) {
                if (PsIsProtectedProcess(proc) || PsIsProtectedProcessLight(proc)) {
                    status = STATUS_ACCESS_DENIED;  // PPL/PP 는 커널에서도 건드리지 않는다
                } else {
                    HANDLE procHandle = nullptr;
                    status = ObOpenObjectByPointer(proc, OBJ_KERNEL_HANDLE, nullptr,
                                                   PROCESS_TERMINATE | PROCESS_QUERY_INFORMATION,
                                                   *PsProcessType, KernelMode, &procHandle);
                    if (NT_SUCCESS(status)) {
                        // 중요 프로세스(BreakOnTermination) 여부 조회. 조회 실패 시 보수적으로 거부.
                        ULONG breakOnTermination = 0;
                        NTSTATUS qs = ZwQueryInformationProcess(
                            procHandle, static_cast<PROCESSINFOCLASS>(29) /*ProcessBreakOnTermination*/,
                            &breakOnTermination, sizeof(breakOnTermination), nullptr);
                        if (!NT_SUCCESS(qs) || breakOnTermination != 0) {
                            status = STATUS_ACCESS_DENIED;
                        } else {
                            status = ZwTerminateProcess(procHandle, STATUS_SUCCESS);
                        }
                        ZwClose(procHandle);
                    }
                }
                ObDereferenceObject(proc);
            }
            break;
        }
        case PawCmdDenyFile:
            status = PawMinifilterAddDeny(msg->path);
            break;
        default:
            status = STATUS_NOT_SUPPORTED;
            break;
    }

    reply->status = NT_SUCCESS(status) ? 0 : (unsigned int)status;
    return status;
}

NTSTATUS PawCreateCommunicationPorts(PFLT_FILTER filter) {
    if (filter == nullptr) return STATUS_INVALID_PARAMETER;
    PawDriverContext* ctx = PawCtx();

    // 보안 디스크립터: 관리자/SYSTEM 만 연결 허용.
    PSECURITY_DESCRIPTOR sd = nullptr;
    NTSTATUS status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING eventName = RTL_CONSTANT_STRING(PAW_EVENT_PORT_NAME);
    UNICODE_STRING cmdName = RTL_CONSTANT_STRING(PAW_COMMAND_PORT_NAME);

    // 1) 이벤트 포트.
    InitializeObjectAttributes(&oa, &eventName,
                               OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, nullptr, sd);
    PFLT_PORT eventPort = nullptr;
    status = FltCreateCommunicationPort(filter, &eventPort, &oa, nullptr,
                                        EventPortConnect, EventPortDisconnect,
                                        EventPortMessage, 1);
    if (!NT_SUCCESS(status)) {
        FltFreeSecurityDescriptor(sd);
        return status;
    }
    ctx->eventServerPort.Attach(eventPort);

    // 2) 명령 포트.
    InitializeObjectAttributes(&oa, &cmdName,
                               OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, nullptr, sd);
    PFLT_PORT cmdPort = nullptr;
    status = FltCreateCommunicationPort(filter, &cmdPort, &oa, nullptr,
                                        CommandPortConnect, CommandPortDisconnect,
                                        CommandPortMessage, 1);
    FltFreeSecurityDescriptor(sd);  // 두 포트 생성 후 해제(포트가 복제 보관)
    if (!NT_SUCCESS(status)) {
        return status;  // 이벤트 포트는 RAII 가드가 Unload 시 닫음
    }
    ctx->commandServerPort.Attach(cmdPort);

    return STATUS_SUCCESS;
}

void PawCloseCommunicationPorts() {
    PawDriverContext* ctx = PawCtx();
    // 서버 포트를 멱등 해제(중복 호출 안전). 클라이언트 포트는 미니필터 매니저가
    // 연결 해제 시 정리한다.
    ctx->eventServerPort.Close();
    ctx->commandServerPort.Close();
}

}  // namespace pawprint
