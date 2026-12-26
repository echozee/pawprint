// ob_cb.cpp
// ObRegisterCallbacks 콜백. lsass 등 민감 프로세스에 대한 핸들 접근을 감시한다.
// (옵션) 신뢰되지 않는 주체의 위험 접근 비트를 제거할 수 있다.
#include "ob_cb.h"
#include "driver_entry.h"
#include <ntstrsafe.h>

namespace pawprint {

// 자격증명 탈취 의심 마스크(LOG_SCHEMA §3.9): VM_READ(0x10) + QUERY_INFORMATION(0x400).
static const ACCESS_MASK PAW_CRED_DUMP_MASK = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;

// 대상 프로세스가 민감 대상(lsass.exe)인지 판정.
static bool IsSensitiveTarget(PEPROCESS targetProcess, WCHAR* imageOut, ULONG imageWchars) {
    if (imageOut && imageWchars > 0) imageOut[0] = L'\0';
    PUNICODE_STRING imageName = nullptr;
    NTSTATUS status = SeLocateProcessImageName(targetProcess, &imageName);
    if (!NT_SUCCESS(status) || imageName == nullptr) {
        return false;
    }
    bool sensitive = false;
    if (imageOut && imageWchars > 0) {
        bool trunc = false;
        PawCopyUnicodeToBuffer(imageName, imageOut, imageWchars, &trunc);
    }
    // 경로 끝이 "lsass.exe" 인지 대소문자 무시로 확인.
    static const UNICODE_STRING LSASS = RTL_CONSTANT_STRING(L"lsass.exe");
    if (imageName->Length >= LSASS.Length) {
        USHORT offsetBytes = imageName->Length - LSASS.Length;
        UNICODE_STRING tail;
        tail.Buffer = (PWCH)((PUCHAR)imageName->Buffer + offsetBytes);
        tail.Length = LSASS.Length;
        tail.MaximumLength = LSASS.Length;
        if (RtlEqualUnicodeString(&tail, &LSASS, TRUE)) {
            sensitive = true;
        }
    }
    ExFreePool(imageName);
    return sensitive;
}

static OB_PREOP_CALLBACK_STATUS PreOperationCallback(
    PVOID registrationContext, POB_PRE_OPERATION_INFORMATION info) {
    UNREFERENCED_PARAMETER(registrationContext);

    if (info == nullptr || info->ObjectType != *PsProcessType) {
        return OB_PREOP_SUCCESS;
    }
    // 커널 내부 핸들 조작은 무시.
    if (info->KernelHandle) {
        return OB_PREOP_SUCCESS;
    }

    PEPROCESS targetProcess = reinterpret_cast<PEPROCESS>(info->Object);
    HANDLE targetPid = PsGetProcessId(targetProcess);
    HANDLE sourcePid = PsGetCurrentProcessId();

    // 자기 자신 접근은 스킵.
    if (targetPid == sourcePid) {
        return OB_PREOP_SUCCESS;
    }

    WCHAR targetImage[PAW_MAX_PATH_WCHARS];
    if (!IsSensitiveTarget(targetProcess, targetImage, PAW_MAX_PATH_WCHARS)) {
        return OB_PREOP_SUCCESS;  // 민감 대상 아님
    }

    // 요청 접근 마스크 추출(생성/복제 구분).
    ACCESS_MASK desired = 0;
    if (info->Operation == OB_OPERATION_HANDLE_CREATE) {
        desired = info->Parameters->CreateHandleInformation.DesiredAccess;
    } else if (info->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        desired = info->Parameters->DuplicateHandleInformation.DesiredAccess;
    }

    // 이벤트 레코드 생성.
    PAW_EVENT_RECORD* rec = reinterpret_cast<PAW_EVENT_RECORD*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(PAW_EVENT_RECORD), 'OwaP'));
    if (rec != nullptr) {
        PawInitRecord(rec, PawEvtProcessAccess);
        rec->header.pid = HandleToUlong(sourcePid);
        rec->u.processAccess.sourcePid = HandleToUlong(sourcePid);
        rec->u.processAccess.targetPid = HandleToUlong(targetPid);
        rec->u.processAccess.grantedAccess = desired;
        RtlStringCchCopyW(rec->u.processAccess.targetImagePath, PAW_MAX_PATH_WCHARS, targetImage);
        PawEmit(rec);
        ExFreePoolWithTag(rec, 'OwaP');
    }

    // (옵션 보호) 자격증명 탈취 의심 마스크면 위험 비트를 제거해 방어.
    // 운영 정책에 따라 활성화. 기본은 가시성만 제공(제거하지 않음)하되,
    // 격리 상태에서는 하드닝으로 비트를 제거한다.
    if ((desired & PAW_CRED_DUMP_MASK) == PAW_CRED_DUMP_MASK &&
        PawCtx()->isolated != 0) {
        if (info->Operation == OB_OPERATION_HANDLE_CREATE) {
            info->Parameters->CreateHandleInformation.DesiredAccess &= ~PROCESS_VM_READ;
        } else if (info->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
            info->Parameters->DuplicateHandleInformation.DesiredAccess &= ~PROCESS_VM_READ;
        }
    }

    return OB_PREOP_SUCCESS;
}

NTSTATUS PawRegisterObCallbacks() {
    // 콜백 등록 구조체는 호출 동안 유효해야 하므로 지역이 아닌 정적 저장소에 둔다.
    static OB_OPERATION_REGISTRATION s_opReg = {};
    static OB_CALLBACK_REGISTRATION s_cbReg = {};

    s_opReg.ObjectType = PsProcessType;
    s_opReg.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    s_opReg.PreOperation = PreOperationCallback;
    s_opReg.PostOperation = nullptr;

    s_cbReg.Version = OB_FLT_REGISTRATION_VERSION;
    s_cbReg.OperationRegistrationCount = 1;
    // altitude 는 레지스트리 콜백과 달라야 한다.
    RtlInitUnicodeString(&s_cbReg.Altitude, L"389998");
    s_cbReg.RegistrationContext = nullptr;
    s_cbReg.OperationRegistration = &s_opReg;

    return PawCtx()->obGuard.Register(&s_cbReg);
}

}  // namespace pawprint
