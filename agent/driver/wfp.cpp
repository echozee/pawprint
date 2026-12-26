// wfp.cpp
// WFP 콜아웃 기반 네트워크 수집 + 차단/격리.
//  - ALE_AUTH_CONNECT(아웃바운드) / ALE_AUTH_RECV_ACCEPT(인바운드) 레이어에 콜아웃 등록.
//  - classify 에서 프로세스 매핑(metadata processId) + 원격 IP/포트로 네트워크 이벤트 생성.
//  - BLOCK_NETWORK / ISOLATE_HOST 시 서브레이어에 차단 필터를 추가하고, 서버 허용 IP 만 통과.
//
// 참고: WFP API 는 <fwpsk.h>/<fwpmk.h> 를 요구한다(WDK 포함). 여기서는 등록/해제와
// classify 이벤트 성형에 집중한다.
//
// 버전 주의: classifyFn/notifyFn 시그니처와 FWPS_CALLOUT/FWPS_FILTER 구조체는 대상 WDK
// NTDDI 버전에 따라 v1/v2/v3 로 달라진다. 아래 classify 는 classifyContext 를 받는
// 최신(FN1/FN2) 형태를 사용한다. 빌드 대상 WDK 에 맞춰 Register 버전(FwpsCalloutRegister/
// Register1/Register2)과 시그니처를 확인·정렬해야 한다(컴파일 미검증 항목).
#include "wfp.h"
#include "driver_entry.h"

// fwpsk.h 는 ndis.h 를 포함하므로 NDIS 6.x 버전 매크로가 먼저 필요하고,
// 내부에서 C4201(무명 구조체)/C4229(구문) 경고가 나므로 포함 구간만 경고를 끈다.
#pragma warning(push)
#pragma warning(disable : 4201 4229)
#include <fwpsk.h>
#include <fwpmk.h>
#pragma warning(pop)
#include <guiddef.h>

namespace pawprint {

// 콜아웃/서브레이어 GUID(고정). 실제 배포 시 고유 GUID 로 교체.
// {7A1C0001-...} 형태. 아래는 예시용 고정 값.
// clang-format off
static const GUID PAW_SUBLAYER_GUID =
    { 0x7a1c0001, 0x1111, 0x4a2b, { 0x8c, 0x3d, 0x00, 0x11, 0x22, 0x33, 0x44, 0x01 } };
static const GUID PAW_CALLOUT_CONNECT_V4 =
    { 0x7a1c0002, 0x1111, 0x4a2b, { 0x8c, 0x3d, 0x00, 0x11, 0x22, 0x33, 0x44, 0x02 } };
static const GUID PAW_CALLOUT_ACCEPT_V4 =
    { 0x7a1c0003, 0x1111, 0x4a2b, { 0x8c, 0x3d, 0x00, 0x11, 0x22, 0x33, 0x44, 0x03 } };
// clang-format on

// WFP 전역 상태(RAII 성격으로 PawUnregisterWfp 에서 해제).
static HANDLE   g_engineHandle = nullptr;
static UINT32   g_calloutIdConnect = 0;
static UINT32   g_calloutIdAccept = 0;
static UINT64   g_blockFilterId = 0;   // BLOCK_NETWORK 필터
static UINT64   g_isolateFilterId = 0; // ISOLATE 필터
static BOOLEAN  g_sublayerAdded = FALSE;

// BFE(Base Filtering Engine) 상태 구독. 드라이버는 부팅 시 BFE 서비스보다 먼저 로드될 수
// 있어 FwpmEngineOpen 이 EPT_NT_NOT_REGISTERED(→ SCM 오류 1753)로 실패한다. 그래서 콜아웃
// 등록은 BFE 가 RUNNING 이 됐을 때 콜백에서 수행하고, STOP_PENDING 이면 엔진 자원을 내려놓는다.
static HANDLE         g_bfeSubscription = nullptr;
static PDEVICE_OBJECT g_wfpDevice = nullptr;
// 등록/해제 직렬화(DriverEntry vs BFE 콜백). FAST_MUTEX 는 IRQL 을 APC_LEVEL 로 올리는데
// FwpmEngineOpen0 은 PASSIVE_LEVEL 이 아니면 STATUS_NOT_SUPPORTED 를 반환하므로(fwpkclnt 확인),
// IRQL 을 바꾸지 않는 KMUTEX 를 사용한다.
static KMUTEX         g_wfpMutex;
static bool           g_wfpMutexInitialized = false;

static void WfpLock() {
    KeWaitForSingleObject(&g_wfpMutex, Executive, KernelMode, FALSE, nullptr);
}
static void WfpUnlock() {
    KeReleaseMutex(&g_wfpMutex, FALSE);
}

// 진단용 세부 단계(wfp.h 의 PawWfpLastStep 주석 참조).
static volatile ULONG g_wfpStep = 0;
ULONG PawWfpLastStep() { return g_wfpStep; }

// 엔진 세션 + 콜아웃/서브레이어/필터 실제 설치(BFE RUNNING 전제). g_wfpMutex 보유 중 호출.
static NTSTATUS RegisterWfpLocked(PDEVICE_OBJECT deviceObject);
// 엔진 세션/콜아웃 해제(멱등). g_wfpMutex 보유 중 호출.
static void UnregisterWfpLocked();

// classify 콜백: 네트워크 이벤트를 성형하고 차단/격리 정책을 적용한다.
static void NTAPI ClassifyConnectV4(const FWPS_INCOMING_VALUES* inFixedValues,
                                    const FWPS_INCOMING_METADATA_VALUES* inMetaValues,
                                    void* layerData, const void* classifyContext,
                                    const FWPS_FILTER* filter, UINT64 flowContext,
                                    FWPS_CLASSIFY_OUT* classifyOut) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (classifyOut == nullptr || inFixedValues == nullptr || inMetaValues == nullptr) return;

    // 기본 허용. 쓰기 권한(FWPS_RIGHT_ACTION_WRITE)이 없으면 actionType 을 건드리면 안 된다(문서).
    const bool canWrite = (classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0;
    if (canWrite) classifyOut->actionType = FWP_ACTION_PERMIT;

    // 원격 주소/포트 추출(ALE_AUTH_CONNECT_V4 인덱스).
    UINT32 remoteIpv4 =
        inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
    UINT16 remotePort =
        inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;
    UINT16 localPort =
        inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT].value.uint16;
    UINT8 protocol =
        inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL].value.uint8;

    // 프로세스 PID 매핑(metadata).
    UINT64 pid = 0;
    if (FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)) {
        pid = inMetaValues->processId;
    }

    PawDriverContext* ctx = PawCtx();

    // 차단/격리 정책 적용.
    bool deny = false;
    if (ctx->networkBlocked != 0) {
        deny = true;
    }
    if (ctx->isolated != 0) {
        // 격리 중에는 서버 허용 IP/포트만 통과.
        UINT32 allowedIp = *reinterpret_cast<const UINT32*>(ctx->allowedServerAddr);
        // WFP 는 호스트 바이트 순서로 값을 제공(remoteIpv4). 허용 IP 는 네트워크 순서로
        // 저장되므로 비교 전 변환이 필요할 수 있다(서비스가 동일 순서로 설정하도록 약속).
        if (!(remoteIpv4 == RtlUlongByteSwap(allowedIp) &&
              remotePort == ctx->allowedServerPort)) {
            deny = true;
        }
    }
    if (deny && canWrite) {
        classifyOut->actionType = FWP_ACTION_BLOCK;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }

    // 네트워크 이벤트 레코드 생성(차단 여부와 무관하게 가시성 확보).
    PAW_EVENT_RECORD* rec = reinterpret_cast<PAW_EVENT_RECORD*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(PAW_EVENT_RECORD), 'NwaP'));
    if (rec != nullptr) {
        PawInitRecord(rec, PawEvtNetworkConnect);
        rec->header.pid = (unsigned int)pid;
        rec->u.networkConnect.protocol = protocol;
        rec->u.networkConnect.direction = 0;  // outbound
        rec->u.networkConnect.srcPort = localPort;
        rec->u.networkConnect.dstPort = remotePort;
        rec->u.networkConnect.addrFamily = 2;  // AF_INET
        // 호스트 순서 → 네트워크 바이트 순서로 4바이트 저장.
        UINT32 beIp = RtlUlongByteSwap(remoteIpv4);
        RtlCopyMemory(rec->u.networkConnect.dstAddr, &beIp, sizeof(beIp));
        PawEmit(rec);
        ExFreePoolWithTag(rec, 'NwaP');
    }
}

static void NTAPI ClassifyAcceptV4(const FWPS_INCOMING_VALUES* inFixedValues,
                                   const FWPS_INCOMING_METADATA_VALUES* inMetaValues,
                                   void* layerData, const void* classifyContext,
                                   const FWPS_FILTER* filter, UINT64 flowContext,
                                   FWPS_CLASSIFY_OUT* classifyOut) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    if (classifyOut == nullptr || inFixedValues == nullptr || inMetaValues == nullptr) return;
    const bool canWrite = (classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0;
    if (canWrite) classifyOut->actionType = FWP_ACTION_PERMIT;

    UINT32 remoteIpv4 =
        inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_ADDRESS].value.uint32;
    UINT16 remotePort =
        inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_PORT].value.uint16;
    UINT16 localPort =
        inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_PORT].value.uint16;
    UINT8 protocol =
        inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_PROTOCOL].value.uint8;

    UINT64 pid = 0;
    if (FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)) {
        pid = inMetaValues->processId;
    }

    PawDriverContext* ctx = PawCtx();
    if ((ctx->isolated != 0 || ctx->networkBlocked != 0) && canWrite) {
        classifyOut->actionType = FWP_ACTION_BLOCK;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }

    PAW_EVENT_RECORD* rec = reinterpret_cast<PAW_EVENT_RECORD*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(PAW_EVENT_RECORD), 'NwaP'));
    if (rec != nullptr) {
        PawInitRecord(rec, PawEvtNetworkConnect);
        rec->header.pid = (unsigned int)pid;
        rec->u.networkConnect.protocol = protocol;
        rec->u.networkConnect.direction = 1;  // inbound
        rec->u.networkConnect.srcPort = remotePort;
        rec->u.networkConnect.dstPort = localPort;
        rec->u.networkConnect.addrFamily = 2;
        UINT32 beIp = RtlUlongByteSwap(remoteIpv4);
        RtlCopyMemory(rec->u.networkConnect.srcAddr, &beIp, sizeof(beIp));
        PawEmit(rec);
        ExFreePoolWithTag(rec, 'NwaP');
    }
}

// notifyFn: 필터 추가/삭제 통지(요구되지만 동작은 불필요).
static NTSTATUS NTAPI CalloutNotify(FWPS_CALLOUT_NOTIFY_TYPE notifyType,
                                    const GUID* filterKey, FWPS_FILTER* filter) {
    UNREFERENCED_PARAMETER(notifyType);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

// 콜아웃 1개를 엔진에 등록하는 헬퍼. stepBase 는 진단 단계 번호의 시작값.
static NTSTATUS RegisterOneCallout(PDEVICE_OBJECT deviceObject, const GUID* calloutKey,
                                   FWPS_CALLOUT_CLASSIFY_FN classifyFn,
                                   const GUID* layerKey, UINT32* outCalloutId,
                                   ULONG stepBase) {
    FWPS_CALLOUT callout = {};
    callout.calloutKey = *calloutKey;
    callout.classifyFn = classifyFn;
    callout.notifyFn = CalloutNotify;
    callout.flowDeleteFn = nullptr;

    g_wfpStep = stepBase;
    NTSTATUS status = FwpsCalloutRegister(deviceObject, &callout, outCalloutId);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    // 관리면 콜아웃 등록(FwpmCalloutAdd) + 레이어 바인딩 필터.
    FWPM_CALLOUT mCallout = {};
    mCallout.calloutKey = *calloutKey;
    mCallout.displayData.name = const_cast<wchar_t*>(L"PawCallout");
    mCallout.applicableLayer = *layerKey;
    g_wfpStep = stepBase + 1;
    status = FwpmCalloutAdd(g_engineHandle, &mCallout, nullptr, nullptr);
    if (!NT_SUCCESS(status)) {
        FwpsCalloutUnregisterById(*outCalloutId);
        return status;
    }

    // 상시 통과(수집) 필터 1개를 레이어에 추가.
    g_wfpStep = stepBase + 2;
    FWPM_FILTER mFilter = {};
    mFilter.layerKey = *layerKey;
    mFilter.displayData.name = const_cast<wchar_t*>(L"PawCollectFilter");
    mFilter.subLayerKey = PAW_SUBLAYER_GUID;
    mFilter.weight.type = FWP_EMPTY;
    mFilter.action.type = FWP_ACTION_CALLOUT_INSPECTION;
    mFilter.action.calloutKey = *calloutKey;
    mFilter.numFilterConditions = 0;
    status = FwpmFilterAdd(g_engineHandle, &mFilter, nullptr, nullptr);
    return status;
}

static NTSTATUS RegisterWfpLocked(PDEVICE_OBJECT deviceObject) {
    if (deviceObject == nullptr) {
        return STATUS_INVALID_PARAMETER;  // 에러 처리
    }
    if (g_engineHandle != nullptr) {
        return STATUS_SUCCESS;  // 이미 등록됨(콜백/DriverEntry 중복 진입 멱등 처리)
    }

    // 1) 엔진 오픈.
    g_wfpStep = 2;
    FWPM_SESSION session = {};
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;  // 세션 종료 시 자동 정리
    NTSTATUS status = FwpmEngineOpen(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session,
                                     &g_engineHandle);
    if (!NT_SUCCESS(status)) {
        g_engineHandle = nullptr;
        return status;
    }

    // 2) 트랜잭션으로 서브레이어 + 콜아웃 설치.
    g_wfpStep = 3;
    status = FwpmTransactionBegin(g_engineHandle, 0);
    if (!NT_SUCCESS(status)) {
        UnregisterWfpLocked();
        return status;
    }

    g_wfpStep = 4;
    FWPM_SUBLAYER subLayer = {};
    subLayer.subLayerKey = PAW_SUBLAYER_GUID;
    subLayer.displayData.name = const_cast<wchar_t*>(L"PawSubLayer");
    subLayer.weight = 0x8000;
    status = FwpmSubLayerAdd(g_engineHandle, &subLayer, nullptr);
    if (NT_SUCCESS(status)) {
        g_sublayerAdded = TRUE;
    } else {
        FwpmTransactionAbort(g_engineHandle);
        UnregisterWfpLocked();
        return status;
    }

    status = RegisterOneCallout(deviceObject, &PAW_CALLOUT_CONNECT_V4, ClassifyConnectV4,
                                &FWPM_LAYER_ALE_AUTH_CONNECT_V4, &g_calloutIdConnect, 5);
    if (NT_SUCCESS(status)) {
        status = RegisterOneCallout(deviceObject, &PAW_CALLOUT_ACCEPT_V4, ClassifyAcceptV4,
                                    &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &g_calloutIdAccept, 8);
    }

    if (!NT_SUCCESS(status)) {
        FwpmTransactionAbort(g_engineHandle);
        UnregisterWfpLocked();
        return status;
    }

    g_wfpStep = 11;
    status = FwpmTransactionCommit(g_engineHandle);
    if (!NT_SUCCESS(status)) {
        UnregisterWfpLocked();
        return status;
    }
    return STATUS_SUCCESS;
}

// 콜아웃 1개를 해제한다. classify 가 진행 중이면 FwpsCalloutUnregisterById 가
// STATUS_DEVICE_BUSY 를 돌려주므로(문서), 짧게 쉬며 재시도한다. 해제에 끝내 실패한 채 드라이버가
// 내려가면 엔진이 언로드된 코드 주소를 들고 있게 되어 다음 classify 에서 크래시한다.
static void UnregisterOneCallout(UINT32* calloutId) {
    if (calloutId == nullptr || *calloutId == 0) return;
    NTSTATUS status = STATUS_DEVICE_BUSY;
    for (ULONG attempt = 0; attempt < 200 && status == STATUS_DEVICE_BUSY; ++attempt) {
        status = FwpsCalloutUnregisterById(*calloutId);
        if (status == STATUS_DEVICE_BUSY) {
            LARGE_INTEGER delay;
            delay.QuadPart = -10 * 10000;  // 10ms(상대 시각)
            KeDelayExecutionThread(KernelMode, FALSE, &delay);
        }
    }
    *calloutId = 0;
}

static void UnregisterWfpLocked() {
    // 1) 엔진 세션을 먼저 닫는다(동적 세션이므로 서브레이어/필터가 자동 삭제되어 새 classify
    //    유입이 멈춘다). BFE 가 이미 내려간 뒤라면 close 가 실패할 수 있으나 핸들은 어차피 무효다.
    if (g_engineHandle != nullptr) {
        FwpmEngineClose(g_engineHandle);
        g_engineHandle = nullptr;
        g_sublayerAdded = FALSE;
        g_blockFilterId = 0;
        g_isolateFilterId = 0;
    }
    // 2) 필터가 사라진 뒤 콜아웃을 해제한다(진행 중 classify 는 BUSY 재시도로 기다린다).
    UnregisterOneCallout(&g_calloutIdConnect);
    UnregisterOneCallout(&g_calloutIdAccept);
}

// BFE 상태 변화 콜백(PASSIVE_LEVEL, 시스템 워커 스레드).
static void NTAPI BfeStateChangeCallback(void* context, FWPM_SERVICE_STATE newState) {
    UNREFERENCED_PARAMETER(context);
    if (!g_wfpMutexInitialized) return;  // 에러 처리: 초기화 전 호출 방어

    WfpLock();
    if (newState == FWPM_SERVICE_RUNNING) {
        // 실패해도 드라이버 전체를 내리지 않는다(네트워크 수집만 비활성). 다음 RUNNING 때 재시도.
        (void)RegisterWfpLocked(g_wfpDevice);
    } else if (newState == FWPM_SERVICE_STOP_PENDING || newState == FWPM_SERVICE_STOPPED) {
        UnregisterWfpLocked();
    }
    WfpUnlock();
}

NTSTATUS PawRegisterWfp(PDEVICE_OBJECT deviceObject) {
    if (deviceObject == nullptr) {
        return STATUS_INVALID_PARAMETER;  // 에러 처리
    }
    if (!g_wfpMutexInitialized) {
        KeInitializeMutex(&g_wfpMutex, 0);
        g_wfpMutexInitialized = true;
    }
    g_wfpDevice = deviceObject;

    // 1) BFE 상태 구독. 부팅 시 BFE 가 아직 안 떠 있어도 RUNNING 전환 시 콜백으로 등록된다.
    g_wfpStep = 1;
    NTSTATUS status = FwpmBfeStateSubscribeChanges(deviceObject, BfeStateChangeCallback,
                                                   nullptr, &g_bfeSubscription);
    if (!NT_SUCCESS(status)) {
        g_bfeSubscription = nullptr;
        return status;
    }

    // 2) 이미 RUNNING 이면 즉시 등록. 구독과 상태 조회 사이의 경쟁은 뮤텍스 + 멱등 처리로 흡수.
    if (FwpmBfeStateGet() == FWPM_SERVICE_RUNNING) {
        WfpLock();
        status = RegisterWfpLocked(deviceObject);
        WfpUnlock();
        if (!NT_SUCCESS(status)) {
            PawUnregisterWfp();
            return status;  // BFE 가 떠 있는데 실패하면 실제 설정 오류이므로 상위에 보고
        }
    }
    return STATUS_SUCCESS;
}

void PawUnregisterWfp() {
    // 구독을 먼저 끊어 해제 중 콜백 재진입을 막는다.
    if (g_bfeSubscription != nullptr) {
        FwpmBfeStateUnsubscribeChanges(g_bfeSubscription);
        g_bfeSubscription = nullptr;
    }
    if (g_wfpMutexInitialized) {
        WfpLock();
        UnregisterWfpLocked();
        WfpUnlock();
    } else {
        UnregisterWfpLocked();
    }
    g_wfpDevice = nullptr;
}

NTSTATUS PawWfpSetNetworkBlock(bool enable) {
    // classify 가 참조하는 상태 플래그만 토글(별도 필터 없이 콜아웃에서 BLOCK).
    InterlockedExchange(&PawCtx()->networkBlocked, enable ? 1 : 0);
    return STATUS_SUCCESS;
}

NTSTATUS PawWfpSetIsolation(bool enable) {
    InterlockedExchange(&PawCtx()->isolated, enable ? 1 : 0);
    return STATUS_SUCCESS;
}

}  // namespace pawprint
