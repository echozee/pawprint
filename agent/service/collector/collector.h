// collector/collector.h
// 드라이버 링버퍼 수신 + (옵션) ETW 소비. 커널 레코드를 계약 Event 로 변환해 싱크로 전달.
#pragma once

#include <functional>
#include <atomic>
#include <thread>
#include <string>
#include "../../common/contract.h"
#include "../../common/raii.h"
#include "../../driver/event_format.h"

namespace pawprint {

// 변환된 이벤트를 받는 싱크(enrich 파이프라인으로 연결).
using EventSink = std::function<void(Event&&)>;

// 커널 수집기. 통신 포트 연결 → 공유 섹션 매핑 → 소비 루프.
class Collector {
public:
    Collector() = default;
    ~Collector();

    Collector(const Collector&) = delete;
    Collector& operator=(const Collector&) = delete;

    // 드라이버에 연결하고 공유 링버퍼를 매핑한다. 성공 여부 반환.
    bool Connect();

    // 소비 스레드 시작(통지 이벤트 대기 → 레코드 변환 → sink).
    bool Start(EventSink sink);

    // 소비 스레드 정지 및 자원 해제.
    void Stop();

    // 드라이버 연결 여부(하트비트 driver_ok).
    bool DriverOk() const { return driverConnected_; }

    // 누적 드롭 수(링버퍼 헤더에서 읽음).
    uint64_t DroppedCount() const;

    // 현재 큐 적체(링버퍼 pending).
    uint32_t QueueLen() const;

private:
    void ConsumeLoop();
    // 커널 레코드 1건 → 계약 Event 변환.
    static Event TranslateRecord(const PAW_EVENT_RECORD& rec);

    UniqueHandle fltEventPort_;     // FilterConnectCommunicationPort 결과(이벤트 포트)
    UniqueFileHandle sectionMap_;   // 복제된 섹션 핸들
    UniqueHandle notifyEvent_;      // 복제된 통지 이벤트
    void* mappedBase_ = nullptr;    // MapViewOfFile 기준(RingHeader 시작)
    uint32_t slotCount_ = 0;
    uint32_t totalSize_ = 0;
    int64_t readIndex_ = 0;         // 소비자 tail(로컬)

    std::thread worker_;
    std::atomic<bool> running_{false};
    std::atomic<bool> driverConnected_{false};
    EventSink sink_;
};

}  // namespace pawprint
