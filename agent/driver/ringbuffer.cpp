// ringbuffer.cpp
// ringbuffer.h 구현. 커널 공유 링버퍼.
#include "ringbuffer.h"

namespace pawprint {

// 풀 태그('PawR').
static const ULONG PAW_RING_POOL_TAG = 'RwaP';

// 임계치 상수(퍼센트).
static const ULONG PAW_SAMPLED_DROP_THRESHOLD = 70;  // 70% 초과 시 Sampled 드롭
static const ULONG PAW_NORMAL_DROP_THRESHOLD  = 90;  // 90% 초과 시 Normal 도 드롭

// 링 전체 크기 상한. MDL 의 Size 필드가 USHORT 라 한 MDL 이 기술할 수 있는 페이지 수는
// 약 8,000개(≈32MB)다. 여유를 두고 28MB 로 제한한다(초과 시 Initialize 가 거부).
static const SIZE_T PAW_RING_MAX_BYTES = 28u * 1024u * 1024u;

RingBuffer::RingBuffer()
    : header_(nullptr),
      slots_(nullptr),
      sectionBase_(nullptr),
      lockMdl_(nullptr),
      pagesLocked_(false),
      sectionHandle_(nullptr),
      notifyEvent_(nullptr),
      notifyEventHandle_(nullptr),
      slotCount_(0) {}

RingBuffer::~RingBuffer() {
    Teardown();
}

EventPriority PriorityForEvent(ULONG eventType) {
    switch (eventType) {
        case PawEvtProcessCreate:
        case PawEvtProcessTerminate:
        case PawEvtThreadCreate:
        case PawEvtProcessAccess:
            return EventPriority::Essential;
        case PawEvtRegistryEvent:
        case PawEvtNamedPipe:
            return EventPriority::Normal;
        case PawEvtNetworkConnect:
        case PawEvtFileEvent:
        case PawEvtImageLoad:
            return EventPriority::Sampled;
        default:
            return EventPriority::Normal;
    }
}

NTSTATUS RingBuffer::Initialize(ULONG slotCount) {
    if (header_ != nullptr) {
        return STATUS_ALREADY_INITIALIZED;  // 에러 처리: 중복 초기화
    }
    if (slotCount == 0 || (slotCount & (slotCount - 1)) != 0) {
        return STATUS_INVALID_PARAMETER;  // 2의 거듭제곱만 허용(인덱스 마스킹 용이)
    }

    slotCount_ = slotCount;

    // 전체 크기 = 헤더 + 슬롯 배열. 오버플로 체크.
    SIZE_T slotArraySize = (SIZE_T)slotCount * sizeof(PAW_EVENT_RECORD);
    SIZE_T totalSize = sizeof(PAW_RING_HEADER) + slotArraySize;
    if (slotArraySize / sizeof(PAW_EVENT_RECORD) != slotCount) {
        return STATUS_INTEGER_OVERFLOW;  // 버퍼 크기 명시적 체크
    }
    if (totalSize > PAW_RING_MAX_BYTES) {
        return STATUS_INVALID_PARAMETER;  // 단일 MDL 로 잠글 수 있는 크기 상한 초과
    }

    // 익명 섹션을 만들어 유저와 공유(핸들은 comm_port 가 ZwDuplicateObject 로 서비스에 넘긴다).
    // 이름을 붙이지 않는 이유: ① \BaseNamedObjects 는 smss 가 만들므로 SYSTEM_START 시점엔 없어
    // 부팅 초기 수집이 불가능했다(2026-10-26 STATUS_OBJECT_PATH_NOT_FOUND) ② 이름이 있으면 보안
    // 디스크립터 없이 누구나 열어 head/레코드를 위조할 수 있다 ③ 서비스가 매핑을 쥔 채 드라이버가
    // 재로드되면 NAME_COLLISION 으로 DriverEntry 가 실패한다.
    OBJECT_ATTRIBUTES objAttr;
    InitializeObjectAttributes(&objAttr, nullptr, OBJ_KERNEL_HANDLE, nullptr, nullptr);

    LARGE_INTEGER maxSize;
    maxSize.QuadPart = (LONGLONG)totalSize;

    NTSTATUS status = ZwCreateSection(&sectionHandle_, SECTION_ALL_ACCESS, &objAttr,
                                      &maxSize, PAGE_READWRITE, SEC_COMMIT, nullptr);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    // 시스템 공간에 매핑하여 커널이 쓸 기준 주소를 얻는다.
    PVOID objPtr = nullptr;
    status = ObReferenceObjectByHandle(sectionHandle_, SECTION_MAP_WRITE,
                                       nullptr /*자기 커널 핸들, 타입 검사 생략*/, KernelMode,
                                       &objPtr, nullptr);
    if (!NT_SUCCESS(status)) {
        Teardown();
        return status;
    }

    SIZE_T viewSize = totalSize;
    status = MmMapViewInSystemSpace(objPtr, &sectionBase_, &viewSize);
    ObDereferenceObject(objPtr);  // 매핑이 참조를 유지하므로 즉시 해제 가능
    if (!NT_SUCCESS(status)) {
        Teardown();
        return status;
    }

    // 뷰 전체를 물리 메모리에 상주시킨다. Push 가 DISPATCH_LEVEL(스핀락)에서 슬롯에 쓰므로
    // 페이지 폴트가 나면 0xD1 버그체크다. 여기(PASSIVE_LEVEL)서 미리 모든 페이지를 잠근다.
    lockMdl_ = IoAllocateMdl(sectionBase_, (ULONG)totalSize, FALSE, FALSE, nullptr);
    if (lockMdl_ == nullptr) {
        Teardown();
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    __try {
        MmProbeAndLockPages(lockMdl_, KernelMode, IoWriteAccess);
        pagesLocked_ = true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        Teardown();
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }

    // 커널이 쓰는 주소는 섹션 뷰(sectionBase_)가 아니라 MDL 의 비페이지드 시스템 매핑을 쓴다.
    // MmProbeAndLockPages 는 물리 페이지만 고정하고 섹션 뷰의 PTE 는 시스템 워킹셋 트리머가
    // 걷어낼 수 있어, 한가한 슬롯에 DISPATCH_LEVEL(스핀락)에서 쓰다 전이 폴트 → 0xD1 이 가능하다.
    // MmGetSystemAddressForMdlSafe 는 트리밍되지 않는 시스템 PTE 로 새 매핑을 만든다(문서상
    // DISPATCH 안전 접근의 정식 경로). 이 매핑은 MmUnlockPages 가 함께 해제한다.
    PVOID kernelVa = MmGetSystemAddressForMdlSafe(lockMdl_, NormalPagePriority | MdlMappingNoExecute);
    if (kernelVa == nullptr) {
        Teardown();
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // 헤더/슬롯 포인터 설정 및 초기화.
    header_ = reinterpret_cast<PAW_RING_HEADER*>(kernelVa);
    slots_ = reinterpret_cast<PUCHAR>(header_) + sizeof(PAW_RING_HEADER);
    RtlZeroMemory(header_, sizeof(PAW_RING_HEADER));
    header_->slotCount = slotCount;
    header_->slotSize = sizeof(PAW_EVENT_RECORD);
    header_->headerVersion = PAW_EVENT_FORMAT_VERSION;

    // 통지 이벤트 생성(자동 리셋, 익명). 유저가 복제 핸들로 대기한다.
    OBJECT_ATTRIBUTES evtAttr;
    InitializeObjectAttributes(&evtAttr, nullptr, OBJ_KERNEL_HANDLE, nullptr, nullptr);
    status = ZwCreateEvent(&notifyEventHandle_, EVENT_ALL_ACCESS, &evtAttr,
                           SynchronizationEvent, FALSE);
    if (!NT_SUCCESS(status)) {
        Teardown();
        return status;
    }
    status = ObReferenceObjectByHandle(notifyEventHandle_, EVENT_MODIFY_STATE,
                                       *ExEventObjectType, KernelMode,
                                       reinterpret_cast<PVOID*>(&notifyEvent_), nullptr);
    if (!NT_SUCCESS(status)) {
        Teardown();
        return status;
    }

    return STATUS_SUCCESS;
}

void RingBuffer::Teardown() {
    if (notifyEvent_ != nullptr) {
        ObDereferenceObject(notifyEvent_);
        notifyEvent_ = nullptr;
    }
    if (notifyEventHandle_ != nullptr) {
        ZwClose(notifyEventHandle_);
        notifyEventHandle_ = nullptr;
    }
    // 잠근 페이지 해제 → MDL 해제 → 뷰 언매핑 순서를 지킨다.
    if (lockMdl_ != nullptr) {
        if (pagesLocked_) {
            // MmGetSystemAddressForMdlSafe 로 만든 시스템 매핑을 먼저 명시적으로 해제한다.
            if ((lockMdl_->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA) != 0 && header_ != nullptr) {
                MmUnmapLockedPages(header_, lockMdl_);
            }
            MmUnlockPages(lockMdl_);
            pagesLocked_ = false;
        }
        IoFreeMdl(lockMdl_);
        lockMdl_ = nullptr;
    }
    if (sectionBase_ != nullptr) {
        MmUnmapViewInSystemSpace(sectionBase_);
        sectionBase_ = nullptr;
    }
    if (sectionHandle_ != nullptr) {
        ZwClose(sectionHandle_);
        sectionHandle_ = nullptr;
    }
    header_ = nullptr;
    slots_ = nullptr;
    slotCount_ = 0;
}

bool RingBuffer::IsAboveThreshold(ULONG percent) const {
    if (header_ == nullptr || slotCount_ == 0) return true;
    LONG64 head = header_->head;
    LONG64 tail = header_->tail;
    LONG64 used = head - tail;
    if (used < 0) used = 0;
    LONG64 limit = (LONG64)slotCount_ * percent / 100;
    return used >= limit;
}

NTSTATUS RingBuffer::Push(const PAW_EVENT_RECORD* record, EventPriority priority) {
    if (header_ == nullptr || record == nullptr) {
        return STATUS_INVALID_PARAMETER;  // 에러 처리
    }

    // 우선순위 기반 드롭 판정(락 밖에서 1차 판단, 노이즈 억제).
    if (priority == EventPriority::Sampled && IsAboveThreshold(PAW_SAMPLED_DROP_THRESHOLD)) {
        InterlockedIncrement64(&header_->dropped);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if (priority == EventPriority::Normal && IsAboveThreshold(PAW_NORMAL_DROP_THRESHOLD)) {
        InterlockedIncrement64(&header_->dropped);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // 생산자 직렬화(여러 콜백이 동시에 Push 가능).
    ScopedSpinLock guard(producerLock_);

    LONG64 head = header_->head;
    LONG64 tail = header_->tail;
    LONG64 used = head - tail;

    // Essential 이라도 완전히 가득 차면 드롭할 수밖에 없다(덮어쓰기 금지 정책).
    if (used >= (LONG64)slotCount_) {
        InterlockedIncrement64(&header_->dropped);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // 슬롯 인덱스 = head & (slotCount-1). 레코드 복사(버퍼 크기 체크 완료).
    ULONG index = (ULONG)(head & (slotCount_ - 1));
    PUCHAR dest = slots_ + (SIZE_T)index * sizeof(PAW_EVENT_RECORD);
    RtlCopyMemory(dest, record, sizeof(PAW_EVENT_RECORD));

    // head 전진(소비자가 볼 수 있도록 메모리 배리어 후 커밋).
    KeMemoryBarrier();
    header_->head = head + 1;

    return STATUS_SUCCESS;
}

void RingBuffer::Signal() {
    if (notifyEvent_ != nullptr) {
        KeSetEvent(notifyEvent_, IO_NO_INCREMENT, FALSE);
    }
}

LONG64 RingBuffer::DroppedCount() const {
    return header_ != nullptr ? header_->dropped : 0;
}

LONG64 RingBuffer::PendingCount() const {
    if (header_ == nullptr) return 0;
    LONG64 used = header_->head - header_->tail;
    return used < 0 ? 0 : used;
}

NTSTATUS RingBuffer::DuplicateSectionHandleForUser(HANDLE userProcess, HANDLE* outHandle) {
    if (sectionHandle_ == nullptr || outHandle == nullptr) {
        return STATUS_INVALID_PARAMETER;
    }
    // 커널 핸들을 유저 프로세스로 복제(유저가 MapViewOfFile 로 공유 메모리 매핑).
    // 소비자가 헤더의 tail 을 전진시켜야 하므로 READ|WRITE 로 부여한다.
    return ZwDuplicateObject(ZwCurrentProcess(), sectionHandle_, userProcess,
                             outHandle, SECTION_MAP_READ | SECTION_MAP_WRITE, 0, 0);
}

NTSTATUS RingBuffer::DuplicateEventHandleForUser(HANDLE userProcess, HANDLE* outHandle) {
    if (notifyEventHandle_ == nullptr || outHandle == nullptr) {
        return STATUS_INVALID_PARAMETER;
    }
    // 서비스가 Stop() 에서 SetEvent 로 대기를 깨우므로 MODIFY_STATE 도 부여한다.
    return ZwDuplicateObject(ZwCurrentProcess(), notifyEventHandle_, userProcess,
                             outHandle, SYNCHRONIZE | EVENT_MODIFY_STATE, 0, 0);
}

}  // namespace pawprint
