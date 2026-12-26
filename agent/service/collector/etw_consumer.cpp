// collector/etw_consumer.cpp
// etw_consumer.h 구현(스캐폴드). 실시간 ETW 세션 골격.
#include "etw_consumer.h"
#include "../../common/logging.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>

namespace pawprint {

const std::vector<EtwProviderSpec>& PawEtwProviders() {
    static const std::vector<EtwProviderSpec> providers = {
        { L"PowerShell", L"{A0C1853B-5C40-4B15-8766-3CF1C58F985A}", 0x0, 4 },  // 4104
        { L"DNS-Client", L"{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}", 0x0, 4 },
        { L"WMI-Activity", L"{1418EF04-B0B4-4623-BF7E-D74AB47BBDAA}", 0x0, 4 },
        { L"AMSI", L"{2A576B87-09A7-520E-C21A-4942F0271D67}", 0x0, 4 },
    };
    return providers;
}

EtwConsumer::~EtwConsumer() {
    Stop();
}

// ETW 레코드 콜백(EVENT_RECORD). 스캐폴드: provider 별 파싱은 TODO.
static void WINAPI EtwEventRecordCallback(PEVENT_RECORD record) {
    if (record == nullptr) return;
    // TODO: record->EventHeader.ProviderId 로 provider 식별 후,
    //  - PowerShell 4104  → script_block Event(script_block_text, script_block_id)
    //  - DNS-Client       → dns_query Event(dns_query_name, dns_answers)
    //  - WMI-Activity      → wmi_activity Event
    //  - AMSI             → script_block Event(amsi_result)
    // TdhGetEventInformation/TdhGetProperty 로 속성을 추출해 sink_ 로 전달한다.
    // (sink_ 는 콜백 컨텍스트에 보관해야 하므로 실제 구현 시 record->UserContext 사용.)
}

bool EtwConsumer::Start(EventSink sink) {
    sink_ = std::move(sink);
    running_ = true;
    // 실제 구현: StartTraceW 로 실시간 세션 생성 → EnableTraceEx2 로 각 provider 활성화
    //            → OpenTraceW(EVENT_TRACE_LOGFILE: ProcessTraceMode=REAL_TIME,
    //              EventRecordCallback=EtwEventRecordCallback) → ProcessTrace(블로킹).
    // 여기서는 소비 스레드 골격만 기동한다.
    (void)&EtwEventRecordCallback;  // 미사용 경고 억제(스캐폴드)
    worker_ = std::thread([this] { ConsumeLoop(); });
    PAW_LOG_INFO("ETW consumer started (scaffold, %zu providers)", PawEtwProviders().size());
    return true;
}

void EtwConsumer::Stop() {
    running_ = false;
    // 실제 구현: CloseTrace(traceHandle_) + ControlTraceW(EVENT_TRACE_CONTROL_STOP).
    if (worker_.joinable()) {
        worker_.join();
    }
}

void EtwConsumer::ConsumeLoop() {
    // 스캐폴드: 실제로는 ProcessTrace 가 블로킹한다. 여기서는 종료 신호까지 대기.
    while (running_) {
        Sleep(200);
    }
}

}  // namespace pawprint
