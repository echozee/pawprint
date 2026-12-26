// collector/etw_consumer.h
// ETW 기반 보조 수집기(PowerShell ScriptBlock 4104, DNS-Client, WMI-Activity, AMSI).
// 커널 드라이버가 보지 못하는 유저모드 텔레메트리를 수집해 계약 Event 로 변환한다.
//
// 구현 수준: 스캐폴드. 실시간 ETW 세션(StartTrace/ProcessTrace)과 각 provider 파서는
// 골격만 제공하고, 레코드 파싱 상세는 TODO 로 표시했다(providerGUID/키워드는 실제 값).
#pragma once

#include <atomic>
#include <thread>
#include <vector>
#include "collector.h"  // EventSink

namespace pawprint {

// 구독할 ETW provider 정의.
struct EtwProviderSpec {
    const wchar_t* name;   // 식별용 이름
    const wchar_t* guid;   // provider GUID 문자열
    uint64_t keywords;     // 키워드 마스크
    uint8_t level;         // TRACE_LEVEL_*
};

// ETW 소비기. 별도 스레드에서 실시간 세션을 소비한다.
class EtwConsumer {
public:
    EtwConsumer() = default;
    ~EtwConsumer();

    EtwConsumer(const EtwConsumer&) = delete;
    EtwConsumer& operator=(const EtwConsumer&) = delete;

    // 세션 시작(sink 로 변환 이벤트 전달).
    bool Start(EventSink sink);
    void Stop();

private:
    void ConsumeLoop();

    std::thread worker_;
    std::atomic<bool> running_{false};
    EventSink sink_;
    void* traceHandle_ = nullptr;  // TRACEHANDLE(불투명)
};

// 구독 대상 provider 목록(실제 GUID).
//  - Microsoft-Windows-PowerShell          {A0C1853B-5C40-4B15-8766-3CF1C58F985A} (4104 ScriptBlock)
//  - Microsoft-Windows-DNS-Client           {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
//  - Microsoft-Windows-WMI-Activity         {1418EF04-B0B4-4623-BF7E-D74AB47BBDAA}
//  - Microsoft-Antimalware-Scan-Interface   {2A576B87-09A7-520E-C21A-4942F0271D67} (AMSI)
const std::vector<EtwProviderSpec>& PawEtwProviders();

}  // namespace pawprint
