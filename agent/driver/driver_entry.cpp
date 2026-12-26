// driver_entry.cpp
// DriverEntry/Unload + 등록 오케스트레이션 + 공용 레코드 헬퍼 구현.
#include "driver_entry.h"
#include "process_cb.h"
#include "thread_cb.h"
#include "image_cb.h"
#include "registry_cb.h"
#include "ob_cb.h"
#include "minifilter.h"
#include "wfp.h"
#include "comm_port.h"

namespace pawprint {

// 전역 컨텍스트(단일 인스턴스) 저장소. 커널에는 CRT(atexit) 가 없어 생성자를 가진 전역 객체를
// 직접 둘 수 없으므로 정적 저장소에 DriverEntry 에서 배치 new 로 생성한다. 소멸자는 호출하지
// 않으며 PawCommonCleanup 이 모든 자원을 명시적으로(멱등) 해제한다. 늦게 도착하는 콜백이
// PawCtx() 로 접근할 수 있으므로 포인터는 언로드 후에도 null 로 되돌리지 않는다.
alignas(PawDriverContext) static unsigned char g_ctxStorage[sizeof(PawDriverContext)];
static PawDriverContext* g_ctxPtr = nullptr;

PawDriverContext* PawCtx() { return g_ctxPtr; }

// 링버퍼 슬롯 수(2의 거듭제곱). 레코드 1건 ≈ 8.7KB 이므로 2048 슬롯 ≈ 18MB 가 비페이지드로
// 상주(잠김)한다. 8192 로 두면 ≈71MB 로 단일 MDL 상한(≈32MB)을 넘어 Initialize 가 실패한다.
static const ULONG PAW_RING_SLOTS = 2048;

void PawInitRecord(PAW_EVENT_RECORD* record, PAW_EVENT_TYPE type) {
    if (record == nullptr) return;
    RtlZeroMemory(record, sizeof(PAW_EVENT_RECORD));
    record->header.version = PAW_EVENT_FORMAT_VERSION;
    record->header.totalSize = sizeof(PAW_EVENT_RECORD);
    record->header.eventType = (unsigned int)type;
    record->header.signatureStatus = (unsigned int)PawSigUnchecked;

    LARGE_INTEGER now;
    KeQuerySystemTimePrecise(&now);  // 100ns UTC
    record->header.timestampUtc = now.QuadPart;
}

void PawCopyUnicodeToBuffer(const UNICODE_STRING* src, WCHAR* dest, ULONG destWchars,
                            bool* truncated) {
    if (dest == nullptr || destWchars == 0) {
        if (truncated) *truncated = true;
        return;  // 에러 처리: 목적지 없음
    }
    // 항상 널 종단 보장.
    dest[0] = L'\0';
    if (src == nullptr || src->Buffer == nullptr || src->Length == 0) {
        return;
    }

    ULONG srcWchars = src->Length / sizeof(WCHAR);
    ULONG maxCopy = destWchars - 1;  // 널 공간 확보(버퍼 크기 명시적 체크)
    bool trunc = false;
    if (srcWchars > maxCopy) {
        srcWchars = maxCopy;
        trunc = true;
    }
    RtlCopyMemory(dest, src->Buffer, srcWchars * sizeof(WCHAR));
    dest[srcWchars] = L'\0';
    if (truncated && trunc) *truncated = true;
}

NTSTATUS PawEmit(PAW_EVENT_RECORD* record) {
    if (record == nullptr) return STATUS_INVALID_PARAMETER;
    EventPriority prio = PriorityForEvent(record->header.eventType);
    NTSTATUS status = g_ctxPtr->ring.Push(record, prio);
    if (NT_SUCCESS(status)) {
        g_ctxPtr->ring.Signal();  // 소비자(서비스) 깨우기
    }
    return status;
}

// ── 프로세스 메타 조회 헬퍼 ───────────────────────────────────────────────
// 모두 PASSIVE_LEVEL 에서만 호출한다(SeLocateProcessImageName/SeQueryInformationToken 은
// 페이지 가능 메모리를 만진다). 프로세스/스레드 알림 콜백은 PASSIVE_LEVEL 이 보장된다.

void PawFillProcessImageByPid(HANDLE pid, WCHAR* dest, ULONG destWchars, bool* truncated) {
    if (dest == nullptr || destWchars == 0) {
        if (truncated) *truncated = true;
        return;  // 에러 처리: 목적지 없음
    }
    dest[0] = L'\0';
    if (pid == nullptr) return;

    PEPROCESS process = nullptr;
    NTSTATUS status = PsLookupProcessByProcessId(pid, &process);
    if (!NT_SUCCESS(status) || process == nullptr) {
        return;  // 에러 처리: 이미 종료된 프로세스 등 → 빈 경로
    }
    // SeLocateProcessImageName 은 PUNICODE_STRING 을 할당해 돌려준다(ExFreePool 로 해제).
    PUNICODE_STRING imageName = nullptr;
    status = SeLocateProcessImageName(process, &imageName);
    if (NT_SUCCESS(status) && imageName != nullptr) {
        PawCopyUnicodeToBuffer(imageName, dest, destWchars, truncated);
        ExFreePool(imageName);
    }
    ObDereferenceObject(process);
}

void PawFillProcessUserSid(PEPROCESS process, WCHAR* dest, ULONG destWchars, bool* truncated) {
    if (dest == nullptr || destWchars == 0) {
        if (truncated) *truncated = true;
        return;  // 에러 처리: 목적지 없음
    }
    dest[0] = L'\0';
    if (process == nullptr) return;

    // 기본 토큰 참조(해제 필수). 생성 알림 시점에는 토큰이 이미 프로세스에 붙어 있다.
    PACCESS_TOKEN token = PsReferencePrimaryToken(process);
    if (token == nullptr) return;

    // SeQueryInformationToken 은 페이지드 풀에 TOKEN_USER 를 할당해 돌려준다(ExFreePool 로 해제).
    PTOKEN_USER tokenUser = nullptr;
    NTSTATUS status = SeQueryInformationToken(token, TokenUser,
                                              reinterpret_cast<PVOID*>(&tokenUser));
    if (NT_SUCCESS(status) && tokenUser != nullptr) {
        if (tokenUser->User.Sid != nullptr && RtlValidSid(tokenUser->User.Sid)) {
            // RtlConvertSidToUnicodeString(AllocateDestinationString=TRUE) 는 버퍼를 할당한다.
            UNICODE_STRING sidString;
            RtlZeroMemory(&sidString, sizeof(sidString));
            status = RtlConvertSidToUnicodeString(&sidString, tokenUser->User.Sid, TRUE);
            if (NT_SUCCESS(status)) {
                PawCopyUnicodeToBuffer(&sidString, dest, destWchars, truncated);
                RtlFreeUnicodeString(&sidString);
            }
        }
        ExFreePool(tokenUser);
    }
    PsDereferencePrimaryToken(token);
}

unsigned int PawQueryProcessIntegrityLevel(PEPROCESS process) {
    if (process == nullptr) return PAW_INTEGRITY_UNKNOWN;

    PACCESS_TOKEN token = PsReferencePrimaryToken(process);
    if (token == nullptr) return PAW_INTEGRITY_UNKNOWN;

    unsigned int level = PAW_INTEGRITY_UNKNOWN;
    // 주의(BSOD 0x3B 5회의 원인): 커널 모드 SeQueryInformationToken 은 TokenIntegrityLevel 같은
    // "ULONG 클래스"(ntifs.h QUERY_TYPE_ULONG: IntegrityLevel/SessionId/UIAccess/...)에 대해
    // 버퍼를 할당하지 않고 **TokenInformation 포인터 슬롯 자체에 ULONG 값을 써 넣는다**
    // (SAL: _At_((PULONG)TokenInformation, _Out_)). 따라서 이 슬롯을 포인터로 역참조하거나
    // ExFreePool 하면 0x2000/0x4000 같은 값을 주소로 쓰게 되어 즉시 크래시한다.
    // TokenUser 등 나머지 클래스만 페이지드 풀 버퍼를 돌려주며 ExFreePool 대상이다.
    ULONG_PTR ridSlot = 0;
    NTSTATUS status = SeQueryInformationToken(token, TokenIntegrityLevel,
                                              reinterpret_cast<PVOID*>(&ridSlot));
    if (NT_SUCCESS(status)) {
        const ULONG rid = static_cast<ULONG>(ridSlot);
        // 유효성 체크: 무결성 RID 는 0x1000 단위(Untrusted 0 ~ Protected 0x5000). 범위 밖은 미조회 처리.
        if (rid <= PAW_INTEGRITY_PROTECTED && (rid & 0x0FFFu) == 0) {
            level = rid;
        }
    }
    PsDereferencePrimaryToken(token);
    return level;
}

// ── Unload ─────────────────────────────────────────────────────────────────
// 등록의 역순으로 해제한다. RAII 가드는 g_ctx 소멸 시점이 아니라 여기서 명시적으로
// 해제 순서를 보장해야 하므로, 명시 해제 함수를 가진 모듈을 먼저 처리한다.
static void PawCommonCleanup() {
    if (g_ctxPtr == nullptr) return;  // 에러 처리: 컨텍스트 미생성(생성 전 실패)
    // 1) 통신 포트부터 닫아 서비스 유입 차단.
    PawCloseCommunicationPorts();
    // 2) WFP 해제.
    PawUnregisterWfp();
    // 3) 미니필터 해제.
    PawUnregisterMinifilter();
    // 4) 나머지 콜백 가드를 등록 역순으로 멱등 해제한다. 전역 객체는 드라이버 언로드 시
    //    C 런타임이 소멸자를 호출하지 않으므로, 각 가드의 Unregister() 를 명시 호출한다.
    //    Unregister() 는 멱등이므로 중복 호출(FilterUnload+DriverUnload)해도 안전하다.
    g_ctxPtr->obGuard.Unregister();
    g_ctxPtr->registryGuard.Unregister();
    g_ctxPtr->imageGuard.Unregister();
    g_ctxPtr->threadGuard.Unregister();
    g_ctxPtr->processGuard.Unregister();
    // 5) 링버퍼 해제.
    g_ctxPtr->ring.Teardown();
    // 6) 디바이스 삭제.
    if (g_ctxPtr->deviceObject != nullptr) {
        IoDeleteDevice(g_ctxPtr->deviceObject);
        g_ctxPtr->deviceObject = nullptr;
    }
}

// 미니필터 FilterUnload 경로(미니필터 매니저 주도 언로드).
NTSTATUS PawFilterUnload(FLT_FILTER_UNLOAD_FLAGS flags) {
    UNREFERENCED_PARAMETER(flags);
    PawCommonCleanup();
    return STATUS_SUCCESS;
}

}  // namespace pawprint

using namespace pawprint;

// DriverEntry 진행 단계 식별자. 실패 시 어느 단계에서 어떤 NTSTATUS 가 났는지
// 서비스 레지스트리 Parameters 에 남겨(LastInitStep/LastInitStatus) 커널 디버거 없이도
// 로드 실패 원인을 확인할 수 있게 한다.
enum PawInitStep : ULONG {
    PawStepNone        = 0,
    PawStepDevice      = 1,
    PawStepRing        = 2,
    PawStepMinifilter  = 3,
    PawStepCommPorts   = 4,
    PawStepProcessCb   = 5,
    PawStepThreadCb    = 6,
    PawStepImageCb     = 7,
    PawStepRegistryCb  = 8,
    PawStepObCb        = 9,
    PawStepWfp         = 10,
};

// <registryPath>\Parameters 에 마지막 초기화 단계/상태를 기록한다(실패해도 무시).
static void PawRecordInitResult(PUNICODE_STRING registryPath, ULONG step, NTSTATUS result) {
    if (registryPath == nullptr || registryPath->Buffer == nullptr) return;  // 에러 처리

    OBJECT_ATTRIBUTES rootAttr;
    InitializeObjectAttributes(&rootAttr, registryPath,
                               OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE rootKey = nullptr;
    if (!NT_SUCCESS(ZwOpenKey(&rootKey, KEY_CREATE_SUB_KEY | KEY_SET_VALUE, &rootAttr))) {
        return;
    }

    UNICODE_STRING paramsName = RTL_CONSTANT_STRING(L"Parameters");
    OBJECT_ATTRIBUTES paramsAttr;
    InitializeObjectAttributes(&paramsAttr, &paramsName,
                               OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, rootKey, nullptr);
    HANDLE paramsKey = nullptr;
    NTSTATUS status = ZwCreateKey(&paramsKey, KEY_SET_VALUE, &paramsAttr, 0, nullptr,
                                  REG_OPTION_NON_VOLATILE, nullptr);
    ZwClose(rootKey);
    if (!NT_SUCCESS(status)) {
        return;
    }

    UNICODE_STRING stepName = RTL_CONSTANT_STRING(L"LastInitStep");
    UNICODE_STRING subStepName = RTL_CONSTANT_STRING(L"LastInitSubStep");
    UNICODE_STRING statusName = RTL_CONSTANT_STRING(L"LastInitStatus");
    ULONG stepValue = step;
    ULONG subStepValue = (step == PawStepWfp) ? PawWfpLastStep() : 0;  // WFP 세부 단계
    ULONG statusValue = (ULONG)result;
    ZwSetValueKey(paramsKey, &stepName, 0, REG_DWORD, &stepValue, sizeof(stepValue));
    ZwSetValueKey(paramsKey, &subStepName, 0, REG_DWORD, &subStepValue, sizeof(subStepValue));
    ZwSetValueKey(paramsKey, &statusName, 0, REG_DWORD, &statusValue, sizeof(statusValue));
    ZwClose(paramsKey);
}

EXTERN_C NTSTATUS DriverEntry(PDRIVER_OBJECT driverObject, PUNICODE_STRING registryPath) {
    NTSTATUS status;
    ULONG step = PawStepNone;

    // 전역 컨텍스트 생성(정적 저장소에 배치 new). 중복 호출 방지.
    if (g_ctxPtr == nullptr) {
        g_ctxPtr = new (g_ctxStorage) PawDriverContext();
    }
    g_ctxPtr->driverObject = driverObject;

    // 0) 제어용 디바이스 생성(레지스트리 콜백 컨텍스트/Ob altitude 용).
    step = PawStepDevice;
    UNICODE_STRING devName = RTL_CONSTANT_STRING(L"\\Device\\PawDrv");
    status = IoCreateDevice(driverObject, 0, &devName, FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &g_ctxPtr->deviceObject);
    if (!NT_SUCCESS(status)) {
        PawRecordInitResult(registryPath, step, status);
        return status;
    }

    // 1) 링버퍼 초기화(공유 섹션 + 통지 이벤트 + 페이지 잠금).
    step = PawStepRing;
    status = g_ctxPtr->ring.Initialize(PAW_RING_SLOTS);
    if (!NT_SUCCESS(status)) goto fail;

    // 2) 미니필터 등록(+FltStartFiltering). 통신 포트 생성에 filter 필요.
    step = PawStepMinifilter;
    status = PawRegisterMinifilter(driverObject);
    if (!NT_SUCCESS(status)) goto fail;

    // 3) 통신 포트(이벤트/명령) 생성.
    step = PawStepCommPorts;
    status = PawCreateCommunicationPorts(g_ctxPtr->filter);
    if (!NT_SUCCESS(status)) goto fail;

    // 4) 알림 콜백 등록(실패 시 전체 롤백). RAII 가드가 개별 해제를 보장.
    step = PawStepProcessCb;
    status = PawRegisterProcessCallbacks();
    if (!NT_SUCCESS(status)) goto fail;
    step = PawStepThreadCb;
    status = PawRegisterThreadCallbacks();
    if (!NT_SUCCESS(status)) goto fail;
    step = PawStepImageCb;
    status = PawRegisterImageCallbacks();
    if (!NT_SUCCESS(status)) goto fail;
    step = PawStepRegistryCb;
    status = PawRegisterRegistryCallbacks();
    if (!NT_SUCCESS(status)) goto fail;
    step = PawStepObCb;
    status = PawRegisterObCallbacks();
    if (!NT_SUCCESS(status)) goto fail;

    // 5) WFP 콜아웃/필터 설치(BFE 미기동 시 구독 후 지연 등록).
    step = PawStepWfp;
    status = PawRegisterWfp(g_ctxPtr->deviceObject);
    if (!NT_SUCCESS(status)) goto fail;

    // 미니필터는 FltRegisterFilter 가 DriverUnload 를 필터 매니저 것으로 설정하고, 언로드 시
    // FLT_REGISTRATION.FilterUnloadCallback(PawFilterUnload) 을 호출한다. 여기서 DriverUnload 를
    // 덮어쓰면 필터 매니저의 언로드 절차를 우회하므로 덮어쓰지 않는다. DriverEntry 실패 경로는
    // 아래 fail: 에서 PawCommonCleanup 으로 직접 정리한다.
    PawRecordInitResult(registryPath, PawStepNone, STATUS_SUCCESS);
    return STATUS_SUCCESS;

fail:
    // 에러 처리: 실패 단계/상태를 기록하고 부분 등록을 모두 역순 정리.
    PawRecordInitResult(registryPath, step, status);
    PawCommonCleanup();
    return status;
}
