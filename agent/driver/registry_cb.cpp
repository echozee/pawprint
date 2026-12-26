// registry_cb.cpp
// CmRegisterCallbackEx 콜백. ASEP(Run/Services/IFEO) 키 변경을 수집한다.
#include "registry_cb.h"
#include "driver_entry.h"
#include <ntstrsafe.h>

namespace pawprint {

// 관심 키 경로 substring(대소문자 무시 비교). 노이즈를 줄이기 위한 화이트리스트.
static bool IsInterestingKeyPath(PCUNICODE_STRING keyPath) {
    if (keyPath == nullptr || keyPath->Buffer == nullptr) return false;

    static const PCWSTR INTERESTING[] = {
        L"\\CurrentVersion\\Run",
        L"\\CurrentVersion\\RunOnce",
        L"\\Services\\",
        L"\\Image File Execution Options\\",  // IFEO
        L"\\CurrentVersion\\Winlogon",
        L"\\CurrentVersion\\Policies\\Explorer\\Run",
    };

    UNICODE_STRING pathUpper = *keyPath;
    for (const PCWSTR needleRaw : INTERESTING) {
        UNICODE_STRING needle;
        RtlInitUnicodeString(&needle, needleRaw);
        // 단순 substring 검색(대소문자 무시). 길이 기반 안전 순회.
        USHORT nWchars = needle.Length / sizeof(WCHAR);
        USHORT hWchars = pathUpper.Length / sizeof(WCHAR);
        if (nWchars == 0 || hWchars < nWchars) continue;
        for (USHORT i = 0; i + nWchars <= hWchars; ++i) {
            bool match = true;
            for (USHORT j = 0; j < nWchars; ++j) {
                WCHAR a = RtlUpcaseUnicodeChar(pathUpper.Buffer[i + j]);
                WCHAR b = RtlUpcaseUnicodeChar(needle.Buffer[j]);
                if (a != b) { match = false; break; }
            }
            if (match) return true;
        }
    }
    return false;
}

// 레지스트리 키 객체에서 전체 경로 문자열을 얻는다(RAII 로 버퍼 해제).
static NTSTATUS GetKeyFullPath(PVOID regObject, WCHAR* dest, ULONG destWchars, bool* truncated) {
    if (dest == nullptr || destWchars == 0) return STATUS_INVALID_PARAMETER;
    dest[0] = L'\0';

    // CmCallbackGetKeyObjectIDEx 는 등록 쿠키로 키 전체 경로(PCUNICODE_STRING)를 돌려준다.
    PCUNICODE_STRING keyName = nullptr;
    NTSTATUS status = CmCallbackGetKeyObjectIDEx(
        PawCtx()->registryGuard.cookie(), regObject, nullptr, &keyName, 0);
    if (!NT_SUCCESS(status) || keyName == nullptr) {
        return status;
    }
    PawCopyUnicodeToBuffer(keyName, dest, destWchars, truncated);
    CmCallbackReleaseKeyObjectIDEx(keyName);
    return STATUS_SUCCESS;
}

static NTSTATUS RegistryCallback(PVOID callbackContext, PVOID argument1, PVOID argument2) {
    UNREFERENCED_PARAMETER(callbackContext);

    REG_NOTIFY_CLASS notifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)argument1;

    // Post 연산 위주로 수집(실제 반영된 변경만).
    PAW_REG_OP op;
    PVOID regObject = nullptr;
    PUNICODE_STRING valueName = nullptr;

    switch (notifyClass) {
        case RegNtPostSetValueKey: {
            auto* info = reinterpret_cast<REG_POST_OPERATION_INFORMATION*>(argument2);
            if (info == nullptr || !NT_SUCCESS(info->Status)) return STATUS_SUCCESS;
            auto* pre = reinterpret_cast<REG_SET_VALUE_KEY_INFORMATION*>(info->PreInformation);
            if (pre == nullptr) return STATUS_SUCCESS;
            op = PawRegSetValue;
            regObject = info->Object;
            valueName = pre->ValueName;
            break;
        }
        case RegNtPostCreateKeyEx: {
            auto* info = reinterpret_cast<REG_POST_OPERATION_INFORMATION*>(argument2);
            if (info == nullptr || !NT_SUCCESS(info->Status)) return STATUS_SUCCESS;
            op = PawRegCreateKey;
            regObject = info->Object;
            break;
        }
        case RegNtPostDeleteKey: {
            auto* info = reinterpret_cast<REG_POST_OPERATION_INFORMATION*>(argument2);
            if (info == nullptr || !NT_SUCCESS(info->Status)) return STATUS_SUCCESS;
            op = PawRegDeleteKey;
            regObject = info->Object;
            break;
        }
        default:
            return STATUS_SUCCESS;  // 관심 밖
    }

    if (regObject == nullptr) return STATUS_SUCCESS;

    // 레코드 구성. 먼저 경로를 얻어 관심 키인지 판단(노이즈 억제).
    WCHAR keyPathBuf[PAW_MAX_PATH_WCHARS];
    bool truncated = false;
    NTSTATUS status = GetKeyFullPath(regObject, keyPathBuf, PAW_MAX_PATH_WCHARS, &truncated);
    if (!NT_SUCCESS(status)) {
        return STATUS_SUCCESS;  // 경로를 못 얻으면 수집 생략
    }

    UNICODE_STRING keyPathUs;
    RtlInitUnicodeString(&keyPathUs, keyPathBuf);
    if (!IsInterestingKeyPath(&keyPathUs)) {
        return STATUS_SUCCESS;  // 화이트리스트 외 → 스킵
    }

    PAW_EVENT_RECORD* rec = reinterpret_cast<PAW_EVENT_RECORD*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(PAW_EVENT_RECORD), 'RwaP'));
    if (rec == nullptr) {
        return STATUS_SUCCESS;
    }
    PawInitRecord(rec, PawEvtRegistryEvent);
    rec->header.pid = HandleToUlong(PsGetCurrentProcessId());
    rec->u.registryEvent.registryOperation = (unsigned int)op;
    if (truncated) rec->header.flags |= PAW_FLAG_TRUNCATED;

    RtlStringCchCopyW(rec->u.registryEvent.registryKeyPath, PAW_MAX_PATH_WCHARS, keyPathBuf);
    if (valueName != nullptr) {
        // ValueName 구조체는 커널이 캡처하지만 Buffer 는 NtSetValueKey 호출자(유저 모드) 메모리를
        // 그대로 가리킨다. Post 시점에 다른 스레드가 그 영역을 해제하면 처리기 없는 페이지 폴트
        // (0x50) 로 죽으므로, 유저 모드 호출이면 ProbeForRead + SEH 로 감싼다(PASSIVE_LEVEL).
        bool vtrunc = false;
        __try {
            UNICODE_STRING vn = *valueName;  // 구조체도 방어적으로 복사
            if (vn.Buffer != nullptr && vn.Length > 0 && ExGetPreviousMode() == UserMode) {
                ProbeForRead(vn.Buffer, vn.Length, sizeof(WCHAR));
            }
            PawCopyUnicodeToBuffer(&vn, rec->u.registryEvent.registryValueName,
                                   PAW_MAX_NAME_WCHARS, &vtrunc);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            rec->u.registryEvent.registryValueName[0] = L'\0';  // 값 이름만 비우고 이벤트는 유지
        }
    }

    PawEmit(rec);
    ExFreePoolWithTag(rec, 'RwaP');
    return STATUS_SUCCESS;
}

NTSTATUS PawRegisterRegistryCallbacks() {
    return PawCtx()->registryGuard.Register(
        reinterpret_cast<PEX_CALLBACK_FUNCTION>(&RegistryCallback), nullptr,
        PawCtx()->driverObject);  // 문서 계약: DRIVER_OBJECT
}

}  // namespace pawprint
