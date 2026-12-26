// ringbuffer.h
// 커널 → 유저 저지연 전달용 공유 링버퍼.
//
// 구조: 페이지파일 백킹 섹션에 [PAW_RING_HEADER][슬롯 배열] 을 만들고 시스템 공간에
// 매핑한다. 이 영역은 섹션 핸들 복제로 유저 서비스 주소공간에도 매핑되어(공유 메모리)
// 복사 없이 읽힌다. 슬롯 하나는 PAW_EVENT_RECORD 고정 크기. 생산자(커널 콜백)는 head 를
// 전진, 소비자(서비스)는 tail 을 전진시키며, 둘 다 원자적 인덱스를 사용한다.
//
// 페이징 주의: 섹션 뷰는 기본적으로 페이지 가능 메모리다. Push 는 스핀락 보유 중
// (DISPATCH_LEVEL) 슬롯에 쓰므로, 뷰 전체를 MDL 로 잠가(MmProbeAndLockPages) 상주시킨다.
// 잠그지 않으면 처음 닿는 페이지에서 페이지 폴트 → DRIVER_IRQL_NOT_LESS_OR_EQUAL(0xD1).
// MDL 하나가 기술할 수 있는 크기 제한(약 32MB) 때문에 전체 크기는 PAW_RING_MAX_BYTES 로 제한한다.
//
// 폭주 제어: 버퍼가 가득 차 가면 "우선순위 기반 드롭"을 적용한다. 네트워크/파일처럼
// 고볼륨 저신호 이벤트는 임계치 초과 시 드롭하고 dropped 카운터를 증가시킨다.
// 프로세스/스레드/프로세스액세스/레지스트리 같은 필수 이벤트는 가능한 보존한다.
#pragma once

#include <ntifs.h>
#include "event_format.h"
#include "kernel_raii.h"

namespace pawprint {

// PAW_RING_HEADER 는 event_format.h 에 정의(커널/유저 공유).

// 이벤트 우선순위(드롭 정책 입력).
enum class EventPriority {
    Essential = 0,   // 절대 드롭 금지(프로세스/스레드/프로세스액세스)
    Normal    = 1,   // 버퍼 부족 시 후순위
    Sampled   = 2,   // 버퍼 임계치 초과 시 우선 드롭(네트워크/파일)
};

// 링버퍼 관리 클래스. 커널 비페이지드 메모리 + 섹션 매핑 소유(RAII).
class RingBuffer {
public:
    RingBuffer();
    ~RingBuffer();

    RingBuffer(const RingBuffer&) = delete;
    RingBuffer& operator=(const RingBuffer&) = delete;

    // 링버퍼와 공유 섹션/통지 이벤트를 생성한다. slotCount 는 2의 거듭제곱.
    NTSTATUS Initialize(ULONG slotCount);

    // 해제(소멸자에서도 호출. 중복 안전).
    void Teardown();

    // 레코드 1건을 링에 넣는다. 우선순위에 따라 드롭될 수 있다.
    // 반환: 실제로 기록되면 STATUS_SUCCESS, 드롭되면 STATUS_INSUFFICIENT_RESOURCES.
    NTSTATUS Push(const PAW_EVENT_RECORD* record, EventPriority priority);

    // 소비자(서비스)가 깨어나도록 통지 이벤트 신호.
    void Signal();

    // 통계.
    LONG64 DroppedCount() const;
    LONG64 PendingCount() const;

    // 유저에게 전달할 섹션 핸들 복제용(서비스가 MapViewOfFile 로 매핑).
    // 소유권은 RAII 가 유지하고, 여기서는 복제 핸들만 유저 프로세스로 넘긴다.
    NTSTATUS DuplicateSectionHandleForUser(HANDLE userProcess, HANDLE* outHandle);
    NTSTATUS DuplicateEventHandleForUser(HANDLE userProcess, HANDLE* outHandle);

    bool valid() const { return header_ != nullptr; }

    // 섹션 전체 바이트 수/슬롯 수(핸들 전달 시 서비스에 알려줌).
    ULONG SlotCount() const { return slotCount_; }
    ULONG TotalSize() const {
        return (ULONG)(sizeof(PAW_RING_HEADER) + (SIZE_T)slotCount_ * sizeof(PAW_EVENT_RECORD));
    }

private:
    // 버퍼 사용률이 임계치를 넘었는지(0~100 중 percent 초과).
    bool IsAboveThreshold(ULONG percent) const;

    // 링버퍼 백킹 메모리(섹션으로 매핑되는 비페이지드 영역).
    // 아래 포인터들은 RAII 가 유일 소유. 외부 유출 금지(kernel_raii.h 예외 규칙).
    PAW_RING_HEADER* header_;     // 섹션 시작 = 헤더
    PUCHAR slots_;                // 헤더 뒤 슬롯 배열 시작
    PVOID sectionBase_;           // MmMapViewInSystemSpace 로 얻은 시스템 매핑 기준
    PMDL lockMdl_;                // 뷰 전체를 상주시키는 MDL(IoAllocateMdl 소유)
    bool pagesLocked_;            // MmProbeAndLockPages 성공 여부(해제 시 MmUnlockPages 필요)
    HANDLE sectionHandle_;        // 공유 섹션 핸들
    PKEVENT notifyEvent_;         // 통지 이벤트 객체 포인터
    HANDLE notifyEventHandle_;    // 통지 이벤트 핸들
    SpinLock producerLock_;       // 생산자 직렬화(다중 콜백 동시 Push)
    ULONG slotCount_;
};

// 이벤트 유형 → 우선순위 매핑(드롭 정책).
EventPriority PriorityForEvent(ULONG eventType);

}  // namespace pawprint
