// collector/collector.cpp
// collector.h 구현. fltlib 로 드라이버 이벤트 포트에 연결하고 공유 섹션을 매핑한다.
#include "collector.h"
#include "../../common/logging.h"
// PAW_RING_HEADER/PAW_EVENT_RECORD 등은 event_format.h(커널/유저 공용)에서 온다.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <fltuser.h>

namespace pawprint {

// 커널 레코드 WCHAR 버퍼 → UTF-8 std::string(안전 변환).
static std::string WideToUtf8(const WCHAR* w) {
    if (w == nullptr || w[0] == L'\0') return std::string();
    int needed = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return std::string();
    std::string out(static_cast<size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, &out[0], needed, nullptr, nullptr);
    return out;
}

// event_type 번호 → 계약 문자열.
static const char* EventTypeString(unsigned int t) {
    switch (t) {
        case PawEvtProcessCreate:    return "process_create";
        case PawEvtProcessTerminate: return "process_terminate";
        case PawEvtThreadCreate:     return "thread_create";
        case PawEvtImageLoad:        return "image_load";
        case PawEvtFileEvent:        return "file_event";
        case PawEvtRegistryEvent:    return "registry_event";
        case PawEvtNetworkConnect:   return "network_connect";
        case PawEvtProcessAccess:    return "process_access";
        case PawEvtNamedPipe:        return "named_pipe";
        default:                     return "process_create";
    }
}

// signature_status 코드 → 계약 문자열.
static const char* SigStatusString(unsigned int s) {
    switch (s) {
        case PawSigValid:      return "valid";
        case PawSigExpired:    return "expired";
        case PawSigRevoked:    return "revoked";
        case PawSigUnsigned:   return "unsigned";
        case PawSigDistrusted: return "distrusted";
        case PawSigError:      return "error";
        default:               return "unchecked";
    }
}

// 무결성 레벨 RID(v2 헤더) → 계약 문자열. 0 은 미조회 → 빈 문자열(서비스 enrich 가 보완).
static const char* IntegrityLevelString(unsigned int rid) {
    if (rid == PAW_INTEGRITY_UNKNOWN) return "";
    if (rid >= PAW_INTEGRITY_PROTECTED) return "Protected";
    if (rid >= PAW_INTEGRITY_SYSTEM)    return "System";
    if (rid >= PAW_INTEGRITY_HIGH)      return "High";
    if (rid >= PAW_INTEGRITY_MEDIUM)    return "Medium";
    if (rid >= PAW_INTEGRITY_LOW)       return "Low";
    return "Untrusted";
}

// 100ns FILETIME(1601 기준) → Unix epoch ns(계약 timestamp_utc).
static int64_t FileTime100nsToUnixNs(int64_t ft100ns) {
    // 1601→1970 차이 = 11644473600 초 = 116444736000000000 (100ns).
    const int64_t EPOCH_DIFF_100NS = 116444736000000000LL;
    int64_t unix100ns = ft100ns - EPOCH_DIFF_100NS;
    return unix100ns * 100;  // 100ns → ns
}

// IPv4 바이트 → 점표기 문자열.
static std::string Ipv4ToString(const unsigned char addr[16]) {
    char buf[16];
    _snprintf_s(buf, sizeof(buf), _TRUNCATE, "%u.%u.%u.%u",
                addr[0], addr[1], addr[2], addr[3]);
    return std::string(buf);
}

Collector::~Collector() {
    Stop();
}

bool Collector::Connect() {
    // 1) 이벤트 포트 연결(fltlib).
    HANDLE port = nullptr;
    HRESULT hr = FilterConnectCommunicationPort(PAW_EVENT_PORT_NAME, 0, nullptr, 0,
                                                nullptr, &port);
    if (FAILED(hr)) {
        PAW_LOG_ERROR("FilterConnectCommunicationPort failed: 0x%08lx", hr);
        driverConnected_ = false;
        return false;
    }
    fltEventPort_.reset(port);

    // 2) 링 핸들 요청.
    PAW_PORT_REQUEST_MSG req = {};
    req.request = PawReqGetRingHandles;
    PAW_RING_HANDLES handles = {};
    DWORD returned = 0;
    hr = FilterSendMessage(fltEventPort_.get(), &req, sizeof(req),
                           &handles, sizeof(handles), &returned);
    if (FAILED(hr) || returned < sizeof(handles)) {
        PAW_LOG_ERROR("FilterSendMessage(GetRingHandles) failed: 0x%08lx", hr);
        return false;
    }

    // 3) 복제받은 섹션/이벤트 핸들을 RAII 로 소유.
    sectionMap_.reset(reinterpret_cast<HANDLE>(handles.sectionHandle));
    notifyEvent_.reset(reinterpret_cast<HANDLE>(handles.eventHandle));
    slotCount_ = handles.slotCount;
    totalSize_ = handles.totalSize;

    // 4) 섹션 매핑(읽기 + tail 갱신용 쓰기).
    mappedBase_ = MapViewOfFile(sectionMap_.get(), FILE_MAP_READ | FILE_MAP_WRITE, 0, 0,
                                totalSize_);
    if (mappedBase_ == nullptr) {
        PAW_LOG_ERROR("MapViewOfFile failed: %lu", GetLastError());
        return false;
    }

    // 5) 공유 헤더 검증: 드라이버/서비스가 다른 event_format.h 로 빌드됐으면 슬롯 크기·개수가
    //    어긋나 매핑 밖을 읽는다(서비스 AV). 계약 불일치는 즉시 실패시킨다.
    if (totalSize_ < sizeof(PAW_RING_HEADER)) {
        PAW_LOG_ERROR("ring header: totalSize %u too small", totalSize_);
        UnmapViewOfFile(mappedBase_);
        mappedBase_ = nullptr;
        return false;
    }
    auto* header = reinterpret_cast<PAW_RING_HEADER*>(mappedBase_);
    const uint64_t expectedTotal =
        sizeof(PAW_RING_HEADER) + static_cast<uint64_t>(header->slotCount) * header->slotSize;
    const bool slotCountPow2 = header->slotCount != 0 &&
                               (header->slotCount & (header->slotCount - 1)) == 0;
    if (header->headerVersion != PAW_EVENT_FORMAT_VERSION ||
        header->slotSize != sizeof(PAW_EVENT_RECORD) ||
        header->slotCount != slotCount_ || !slotCountPow2 ||
        expectedTotal != totalSize_) {
        PAW_LOG_ERROR("ring header mismatch: version=%lu(expected %u) slotSize=%lu(expected %zu) "
                      "slotCount=%lu(handles %u) totalSize=%u(expected %llu)",
                      header->headerVersion, PAW_EVENT_FORMAT_VERSION, header->slotSize,
                      sizeof(PAW_EVENT_RECORD), header->slotCount, slotCount_, totalSize_,
                      static_cast<unsigned long long>(expectedTotal));
        UnmapViewOfFile(mappedBase_);
        mappedBase_ = nullptr;
        return false;
    }
    readIndex_ = header->tail;  // 현재 tail 부터 소비
    driverConnected_ = true;
    PAW_LOG_INFO("collector connected: slots=%u totalSize=%u", slotCount_, totalSize_);
    return true;
}

bool Collector::Start(EventSink sink) {
    if (!driverConnected_ || mappedBase_ == nullptr) {
        return false;
    }
    sink_ = std::move(sink);
    running_ = true;
    worker_ = std::thread([this] { ConsumeLoop(); });
    return true;
}

void Collector::Stop() {
    running_ = false;
    if (notifyEvent_.valid()) {
        SetEvent(notifyEvent_.get());  // 대기 깨우기
    }
    if (worker_.joinable()) {
        worker_.join();
    }
    if (mappedBase_ != nullptr) {
        UnmapViewOfFile(mappedBase_);
        mappedBase_ = nullptr;
    }
    driverConnected_ = false;
}

void Collector::ConsumeLoop() {
    auto* header = reinterpret_cast<PAW_RING_HEADER*>(mappedBase_);
    auto* slots = reinterpret_cast<unsigned char*>(mappedBase_) + sizeof(PAW_RING_HEADER);

    while (running_) {
        // 통지 이벤트 대기(최대 500ms 로 폴백하여 running_ 재확인).
        WaitForSingleObject(notifyEvent_.get(), 500);

        // head 까지 소비.
        for (;;) {
            if (!running_) break;
            int64_t head = header->head;
            if (readIndex_ >= head) break;  // 더 읽을 것 없음

            uint32_t index = static_cast<uint32_t>(readIndex_ & (slotCount_ - 1));
            const auto* rec = reinterpret_cast<const PAW_EVENT_RECORD*>(
                slots + static_cast<size_t>(index) * sizeof(PAW_EVENT_RECORD));

            // 버전 체크(형식 불일치 레코드 거부).
            if (rec->header.version == PAW_EVENT_FORMAT_VERSION && sink_) {
                Event ev = TranslateRecord(*rec);
                sink_(std::move(ev));
            }

            readIndex_++;
            // 소비 완료를 생산자에 알리기 위해 tail 전진(공유 헤더 갱신).
            header->tail = readIndex_;
        }
    }
}

Event Collector::TranslateRecord(const PAW_EVENT_RECORD& rec) {
    Event ev;
    EventCommon& c = ev.common;

    c.event_type = EventTypeString(rec.header.eventType);
    c.action = c.event_type;  // 세분 action 은 서버/후속에서 정제
    c.timestamp_utc = FileTime100nsToUnixNs(rec.header.timestampUtc);
    c.pid = rec.header.pid;
    c.ppid = rec.header.ppid;
    c.session_id = rec.header.sessionId;
    c.signature_status = SigStatusString(rec.header.signatureStatus);
    c.process_guid = WideToUtf8(rec.header.processGuid);
    c.parent_process_guid = WideToUtf8(rec.header.parentProcessGuid);
    c.image_path = WideToUtf8(rec.header.imagePath);
    c.parent_image_path = WideToUtf8(rec.header.parentImagePath);
    c.command_line = WideToUtf8(rec.header.commandLine);
    c.user_sid = WideToUtf8(rec.header.userSid);
    c.integrity_level = IntegrityLevelString(rec.header.integrityLevel);
    // event_id/host_id/hostname/sensor_version/user/sha256 등은 enrich 단계에서 채움.

    // 타입별 fields.
    switch (rec.header.eventType) {
        case PawEvtProcessTerminate:
            ev.fields.push_back(FieldEntry::I64("exit_code", rec.u.processTerminate.exitCode));
            break;
        case PawEvtThreadCreate:
            ev.fields.push_back(FieldEntry::U64("source_pid", rec.u.threadCreate.sourcePid));
            ev.fields.push_back(FieldEntry::U64("target_pid", rec.u.threadCreate.targetPid));
            ev.fields.push_back(FieldEntry::U64("new_thread_id", rec.u.threadCreate.newThreadId));
            ev.fields.push_back(FieldEntry::Str("target_image",
                                                WideToUtf8(rec.u.threadCreate.targetImagePath)));
            break;
        case PawEvtImageLoad:
            ev.fields.push_back(FieldEntry::Str("module_path",
                                                WideToUtf8(rec.u.imageLoad.modulePath)));
            break;
        case PawEvtFileEvent: {
            static const char* OPS[] = {"create", "write", "delete", "rename"};
            unsigned int op = rec.u.fileEvent.fileOperation;
            ev.fields.push_back(FieldEntry::Str("file_operation",
                                                op < 4 ? OPS[op] : "create"));
            ev.fields.push_back(FieldEntry::Str("file_path",
                                                WideToUtf8(rec.u.fileEvent.filePath)));
            if (rec.u.fileEvent.oldFilePath[0] != L'\0') {
                ev.fields.push_back(FieldEntry::Str("old_file_path",
                                                    WideToUtf8(rec.u.fileEvent.oldFilePath)));
            }
            break;
        }
        case PawEvtRegistryEvent: {
            static const char* OPS[] = {"create_key", "delete_key", "set_value", "rename"};
            unsigned int op = rec.u.registryEvent.registryOperation;
            ev.fields.push_back(FieldEntry::Str("registry_operation",
                                                op < 4 ? OPS[op] : "set_value"));
            ev.fields.push_back(FieldEntry::Str("registry_key",
                                                WideToUtf8(rec.u.registryEvent.registryKeyPath)));
            ev.fields.push_back(FieldEntry::Str("registry_value",
                                                WideToUtf8(rec.u.registryEvent.registryValueName)));
            break;
        }
        case PawEvtNetworkConnect: {
            // 드라이버는 outbound(ALE_AUTH_CONNECT) 면 dstAddr 에 원격 IP, inbound(ALE_AUTH_RECV_ACCEPT) 면
            // srcAddr 에 원격 IP 를 담는다. 측면 이동 상관(A outbound ↔ B inbound) 을 위해 방향과 양쪽을
            // 모두 보낸다. 로컬 IP 는 커널 레코드에 없어 비워 둔다(서버가 호스트 IP 로 보정).
            const bool inbound = (rec.u.networkConnect.direction == 1);
            ev.fields.push_back(FieldEntry::Str("direction", inbound ? "inbound" : "outbound"));
            ev.fields.push_back(FieldEntry::Str("protocol",
                                                rec.u.networkConnect.protocol == 17 ? "udp" : "tcp"));
            if (inbound) {
                ev.fields.push_back(FieldEntry::Str("src_ip",
                                                    Ipv4ToString(rec.u.networkConnect.srcAddr)));
                ev.fields.push_back(FieldEntry::U64("src_port", rec.u.networkConnect.srcPort));
                ev.fields.push_back(FieldEntry::U64("dst_port", rec.u.networkConnect.dstPort));
            } else {
                ev.fields.push_back(FieldEntry::U64("src_port", rec.u.networkConnect.srcPort));
                ev.fields.push_back(FieldEntry::Str("dst_ip",
                                                    Ipv4ToString(rec.u.networkConnect.dstAddr)));
                ev.fields.push_back(FieldEntry::U64("dst_port", rec.u.networkConnect.dstPort));
            }
            break;
        }
        case PawEvtProcessAccess: {
            char mask[16];
            _snprintf_s(mask, sizeof(mask), _TRUNCATE, "0x%x",
                        rec.u.processAccess.grantedAccess);
            ev.fields.push_back(FieldEntry::Str("target_image",
                                                WideToUtf8(rec.u.processAccess.targetImagePath)));
            ev.fields.push_back(FieldEntry::Str("access", mask));
            break;
        }
        case PawEvtNamedPipe:
            ev.fields.push_back(FieldEntry::Str("pipe_name",
                                                WideToUtf8(rec.u.namedPipe.pipeName)));
            break;
        default:
            break;
    }
    return ev;
}

uint64_t Collector::DroppedCount() const {
    if (mappedBase_ == nullptr) return 0;
    auto* header = reinterpret_cast<PAW_RING_HEADER*>(mappedBase_);
    return static_cast<uint64_t>(header->dropped);
}

uint32_t Collector::QueueLen() const {
    if (mappedBase_ == nullptr) return 0;
    auto* header = reinterpret_cast<PAW_RING_HEADER*>(mappedBase_);
    int64_t used = header->head - header->tail;
    return used < 0 ? 0 : static_cast<uint32_t>(used);
}

}  // namespace pawprint
