// main.cpp
// PawSensor.exe — Windows 서비스 진입점.
//  SERVICE_TABLE_ENTRY / StartServiceCtrlDispatcher / SCM 제어 핸들러.
//  파이프라인: collector(드라이버+ETW) → enrich → 로컬 룰/등급 → SQLite 저장 →
//              업로더(모드별 선별 + T0 문맥, HTTP+JSON). docs/COLLECTION_TIERS.md.
//  부가: heartbeat, command poll → responder, selfprotect.
#include "config.h"
#include "collector/collector.h"
#include "collector/etw_consumer.h"
#include "enrich/enrich.h"
#include "transport/http_transport.h"
#include "store/eventstore.h"
#include "responder/responder.h"
#include "selfprotect/selfprotect.h"
#include "localrules/localrules.h"
#include "collection/tier.h"
#include "../common/logging.h"
#include "../common/raii.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <algorithm>
#include <memory>
#include <mutex>
#include <vector>
#include <thread>
#include <atomic>
#include <string>
#include <iterator>

namespace pawprint {

static const wchar_t* PAW_SERVICE_NAME = L"PawSensor";

// 서비스 전체 애플리케이션. 단일 인스턴스.
class ServiceApp {
public:
    static ServiceApp& Instance() {
        static ServiceApp app;
        return app;
    }

    // SCM 상태 업데이트 헬퍼.
    void ReportStatus(DWORD state, DWORD exitCode, DWORD waitHint) {
        status_.dwCurrentState = state;
        status_.dwWin32ExitCode = exitCode;
        status_.dwWaitHint = waitHint;
        if (state == SERVICE_START_PENDING) {
            status_.dwControlsAccepted = 0;
        } else {
            status_.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
        }
        if (state == SERVICE_RUNNING || state == SERVICE_STOPPED) {
            status_.dwCheckPoint = 0;
        } else {
            status_.dwCheckPoint = ++checkPoint_;
        }
        if (statusHandle_ != nullptr) {
            SetServiceStatus(statusHandle_, &status_);
        }
    }

    void SetStatusHandle(SERVICE_STATUS_HANDLE h) { statusHandle_ = h; }

    // 정지 요청(제어 핸들러에서 호출).
    void RequestStop() {
        running_ = false;
        SetEvent(stopEvent_.get());
    }

    // 서비스 본체.
    void Run();

private:
    ServiceApp() {
        status_.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
        status_.dwServiceSpecificExitCode = 0;
        stopEvent_.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        uploadWakeEvent_.reset(CreateEventW(nullptr, FALSE, FALSE, nullptr));  // 자동 리셋
    }

    // 등록(enroll) 또는 저장된 자격 로드.
    bool EnrollOrLoad();
    // 상태 파일 경로.
    std::wstring StateFilePath() const { return config_.stateDir + L"\\agent.state"; }
    bool LoadState();
    bool SaveState();

    // 파이프라인 스레드.
    void SenderThread();
    void HeartbeatThread();
    void CommandPollThread();

    // 업로드 1회(모드별 선별 + T0 문맥 추적). SenderThread 전용.
    void UploadOnce(const CollectionBlock& cfg);
    // 선별된 행들을 한 본문으로 전송하고 성공 시 업로드 플래그. 실패(오프라인) 시 false.
    bool SendStoredBatch(const std::vector<StoredEvent>& rows);

    // 수집 싱크(collector/ETW 가 호출). 등급 판정 후 저장소 버퍼에 적재.
    void OnEvent(Event&& ev);

    // 로컬 kill 자동 대응(단계 C). enforce 켜진 번들에서 kill 룰이 맞은 이벤트의 대상을
    // 종료하고, 감사 로그와 서버 보고 대기열(LOCAL-<event_id>-<rule_id>)에 남긴다.
    void ExecuteLocalResponse(Event& ev, const std::vector<LocalDetection>& kills,
                              const LocalPolicy& policy);
    // 시간당 상한 슬롯 확보. 가득 차면 false(강등: 태그만 남긴다).
    bool TakeResponseSlot(uint32_t maxPerHour);
    // 감사 로그 한 줄 추가(<stateDir>\response-audit.log, UTF-8). 실패는 무시.
    void AppendResponseAudit(const std::string& line);
    // 로컬 대응 결과 대기열 전송(CommandPollThread). 실패분은 되돌려 다음 주기에 재시도.
    void FlushLocalResults();

    AgentConfig config_;
    SERVICE_STATUS status_ = {};
    SERVICE_STATUS_HANDLE statusHandle_ = nullptr;
    DWORD checkPoint_ = 0;

    UniqueHandle stopEvent_;
    std::atomic<bool> running_{false};

    // 구성 요소.
    std::unique_ptr<HttpTransport> transport_;
    std::unique_ptr<Enricher> enricher_;
    std::unique_ptr<Collector> collector_;
    std::unique_ptr<EtwConsumer> etw_;
    std::unique_ptr<Responder> responder_;
    std::unique_ptr<EventStore> store_;
    std::unique_ptr<LocalRules> localRules_;
    TierClassifier classifier_;  // 수집 등급 판정 + 통계
    // 업로더가 쓰는 수집 설정(번들 수명에 묶인 별칭 포인터, 시작 시 1회 설정).
    std::shared_ptr<const CollectionBlock> collectionCfg_;

    HostIdentity host_;
    std::string savedToken_;   // enroll 로 받은 agent_token(상태 파일 저장용)

    // T0 문맥 추적: 업로드된 alert 별로 창(before/after)이 닫힐 때까지 T2 를 따라 올린다.
    struct PendingContext {
        std::string guid;
        std::string parentGuid;
        int64_t t0Ns = 0;
        int64_t deadlineNs = 0;  // t0 + after + 여유
    };
    std::vector<PendingContext> pendingContexts_;  // SenderThread 전용(락 불필요)

    UniqueHandle uploadWakeEvent_;  // T0 저장 시 업로더 즉시 깨움
    std::atomic<bool> isolated_{false};

    // 로컬 자동 대응(단계 C) 상태. OnEvent(수집/ETW 스레드)와 CommandPollThread 가
    // 함께 만지므로 뮤텍스로 보호한다. responseTicksMs_ 는 최근 1시간 실행 시각(ms 틱).
    std::mutex responseMutex_;
    std::vector<uint64_t> responseTicksMs_;
    std::vector<CommandResult> localResults_;

    std::thread senderThread_;
    std::thread heartbeatThread_;
    std::thread commandThread_;
};

void ServiceApp::OnEvent(Event&& ev) {
    // 1단계 보강(즉시): 경로 정규화, 행위자/부모 이미지·GUID, 사용자 SID.
    // 프로세스가 살아 있을 때 조회해야 하므로 큐에 넣기 전에 한다. 로컬 룰도 정규화된 경로를 본다.
    if (enricher_) {
        enricher_->EnrichImmediate(ev);
    }
    // 로컬 룰 평가. tag/kill 매칭은 이벤트에 태그(local_rule_id/local_level/local_mode)를 붙여
    // 서버로 보내고(T0), collect 매칭은 수집 등급 승격(T2→T1)만 한다.
    // kill 룰은 정책 enforce 가 꺼져 있으면 dry-run(로그만), 켜져 있으면 실제 종료(단계 C).
    LocalMatchSummary summary;
    if (localRules_) {
        auto bundle = localRules_->Bundle();
        const bool enforce = bundle && bundle->policy.enforce;
        auto dets = localRules_->Evaluate(ev);
        std::vector<LocalDetection> killDets;
        std::string ids, topLevel, topMode = "tag";
        for (const auto& d : dets) {
            if (d.action.mode == LocalMode::Collect) {
                summary.collect = true;  // 승격 전용: 태그·로그 없음
                continue;
            }
            summary.alert = true;
            if (!ids.empty()) ids += ";";
            ids += d.ruleId;
            if (topLevel.empty()) topLevel = d.severity;
            const bool kill = (d.action.mode == LocalMode::Kill);
            if (kill) {
                topMode = "kill";
                killDets.push_back(d);
            }
            PAW_LOG_WARN("local detection %s (%s) sev=%s mode=%s pid=%u image=%s%s",
                         d.ruleId.c_str(), d.attackTechnique.c_str(), d.severity.c_str(),
                         kill ? "kill" : "tag", ev.common.pid, ev.common.image_path.c_str(),
                         (kill && !enforce) ? " [dry-run: enforce off]" : "");
        }
        if (summary.alert) {
            ev.fields.push_back(FieldEntry::Str("local_rule_id", ids));
            ev.fields.push_back(FieldEntry::Str("local_level", topLevel));
            ev.fields.push_back(FieldEntry::Str("local_mode", topMode));
        }
        if (enforce && !killDets.empty()) {
            ExecuteLocalResponse(ev, killDets, bundle->policy);
        }
    }
    // 긴급 오버라이드(레지스트리 DisabledEventTypes/FileExtAllow): 등급과 무관하게 최우선 드롭.
    if (!config_.collection.ShouldCollect(ev)) {
        classifier_.CountOverrideDrop(RuleMatcher::ToLowerAscii(ev.common.event_type));
        return;
    }
    // 수집 등급 판정(T0 alert / T1 core / T2 context / T3 drop). T3 는 DB 에도 안 쓴다.
    const Tier tier = classifier_.Classify(ev, summary);
    if (tier == Tier::Drop) {
        return;
    }
    ev.common.tier = TierName(tier);
    // T3 제외 전부 로컬 저장소로. 업로드는 SenderThread 가 모드별로 고른다.
    store_->Append(std::move(ev), tier);
    if (tier == Tier::Alert) {
        SetEvent(uploadWakeEvent_.get());  // T0 은 즉시 업로드
    }
}

namespace {

// 경로 끝의 파일 이름(소문자 ASCII). 보호 목록(protected_images, 소문자 파일명)과 비교용.
std::string LowerFileName(const std::string& path) {
    size_t pos = path.find_last_of("\\/");
    std::string name = (pos == std::string::npos) ? path : path.substr(pos + 1);
    return RuleMatcher::ToLowerAscii(name);
}

std::wstring Utf8ToWideStr(const std::string& s) {
    if (s.empty()) return std::wstring();
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (needed <= 0) return std::wstring();
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &out[0], needed);
    return out;
}

// 감사 로그용 UTC 타임스탬프("2026-11-06T13:41:31Z").
std::string UtcNowString() {
    SYSTEMTIME st;
    GetSystemTime(&st);
    char buf[32];
    _snprintf_s(buf, sizeof(buf), _TRUNCATE, "%04u-%02u-%02uT%02u:%02u:%02uZ",
                st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

bool IsProtectedImage(const std::string& imagePath, const LocalPolicy& policy) {
    const std::string name = LowerFileName(imagePath);
    if (name.empty()) return false;
    for (const auto& p : policy.protectedImages) {
        if (name == p) return true;
    }
    return false;
}

}  // namespace

bool ServiceApp::TakeResponseSlot(uint32_t maxPerHour) {
    const uint64_t now = GetTickCount64();
    std::lock_guard<std::mutex> g(responseMutex_);
    // 1시간 지난 기록 제거.
    responseTicksMs_.erase(
        std::remove_if(responseTicksMs_.begin(), responseTicksMs_.end(),
                       [now](uint64_t t) { return now - t > 3600ull * 1000; }),
        responseTicksMs_.end());
    if (maxPerHour != 0 && responseTicksMs_.size() >= maxPerHour) {
        return false;
    }
    responseTicksMs_.push_back(now);
    return true;
}

void ServiceApp::AppendResponseAudit(const std::string& line) {
    // 서비스 로그와 별개의 대응 감사 추적. 한 줄 = 시각 + 판정 + 결과.
    UniqueFileHandle f(CreateFileW((config_.stateDir + L"\\response-audit.log").c_str(),
                                   FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                                   FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!f.valid()) return;
    std::string out = line + "\r\n";
    DWORD written = 0;
    WriteFile(f.get(), out.data(), (DWORD)out.size(), &written, nullptr);
}

void ServiceApp::ExecuteLocalResponse(Event& ev, const std::vector<LocalDetection>& kills,
                                      const LocalPolicy& policy) {
    // 보고 ID(LOCAL-<event_id>-<rule_id>)에 쓸 이벤트 ID 를 지금 확정한다.
    // 2단계 보강(Enrich)은 비어 있을 때만 새로 만들므로 업로드 이벤트와 같은 ID 로 이어진다.
    if (ev.common.event_id.empty()) {
        ev.common.event_id = Enricher::NewUuid();
    }
    const uint32_t selfPid = GetCurrentProcessId();
    for (const auto& d : kills) {
        struct Target {
            uint32_t pid;
            bool parent;
            const std::string* image;
        };
        std::vector<Target> targets;
        if (d.action.target == KillTarget::Self || d.action.target == KillTarget::SelfAndParent) {
            targets.push_back({ev.common.pid, false, &ev.common.image_path});
        }
        if (d.action.target == KillTarget::Parent || d.action.target == KillTarget::SelfAndParent) {
            targets.push_back({ev.common.ppid, true, &ev.common.parent_image_path});
        }
        for (const auto& t : targets) {
            // 실행 전 안전 검사. 걸리면 강등(태그는 이미 붙어 전송된다).
            std::string skip;
            if (t.pid == 0 || t.pid == 4) {
                skip = "system pid";
            } else if (t.pid == selfPid) {
                skip = "sensor self";
            } else if (IsProtectedImage(*t.image, policy)) {
                skip = "protected image";
            } else if (t.parent && d.action.skipSignedParent) {
                const std::string sig = Enricher::VerifyAuthenticode(Utf8ToWideStr(*t.image));
                if (sig == "valid" || sig == "catalog") {
                    skip = "signed parent (" + sig + ")";
                }
            }
            if (skip.empty() && !TakeResponseSlot(policy.maxActionsPerHour)) {
                skip = "rate limit (max_actions_per_hour)";
            }
            if (!skip.empty()) {
                PAW_LOG_WARN("local response demoted to tag: rule=%s pid=%u image=%s reason=%s",
                             d.ruleId.c_str(), t.pid, t.image->c_str(), skip.c_str());
                AppendResponseAudit(UtcNowString() + " SKIP rule=" + d.ruleId +
                                    " pid=" + std::to_string(t.pid) + " image=" + *t.image +
                                    " reason=" + skip);
                continue;
            }
            Command cmd;
            cmd.command_id = "LOCAL-" + ev.common.event_id + "-" + d.ruleId + (t.parent ? "-P" : "");
            cmd.type = "KILL_PROCESS";
            cmd.args.push_back({"pid", std::to_string(t.pid)});
            cmd.issued_by = "sensor-local";
            cmd.host_id = host_.hostId;
            CommandResult res = responder_->Execute(cmd);
            res.host_id = host_.hostId;
            res.process_guid = ev.common.process_guid;
            res.rule_id = d.ruleId;
            PAW_LOG_WARN("local response executed: rule=%s pid=%u image=%s -> %s (%s)",
                         d.ruleId.c_str(), t.pid, t.image->c_str(), res.state.c_str(),
                         res.message.c_str());
            AppendResponseAudit(UtcNowString() + " " + res.state + " rule=" + d.ruleId +
                                " pid=" + std::to_string(t.pid) + " image=" + *t.image +
                                " msg=" + res.message + " cmd=" + cmd.command_id);
            {
                std::lock_guard<std::mutex> g(responseMutex_);
                localResults_.push_back(std::move(res));
            }
        }
    }
}

void ServiceApp::FlushLocalResults() {
    std::vector<CommandResult> pend;
    {
        std::lock_guard<std::mutex> g(responseMutex_);
        pend.swap(localResults_);
    }
    for (size_t i = 0; i < pend.size(); ++i) {
        TransportResult r = transport_->SendResult(pend[i]);
        if (!r.ok) {
            // 오프라인: 남은 결과를 되돌려 다음 폴링 주기에 재시도.
            std::lock_guard<std::mutex> g(responseMutex_);
            localResults_.insert(localResults_.begin(), pend.begin() + static_cast<ptrdiff_t>(i),
                                 pend.end());
            break;
        }
        PAW_LOG_INFO("local response reported: %s state=%s", pend[i].command_id.c_str(),
                     pend[i].state.c_str());
    }
}

bool ServiceApp::LoadState() {
    UniqueFileHandle f(CreateFileW(StateFilePath().c_str(), GENERIC_READ, FILE_SHARE_READ,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!f.valid()) return false;
    char buf[1024];
    DWORD read = 0;
    if (!ReadFile(f.get(), buf, sizeof(buf) - 1, &read, nullptr) || read == 0) {
        return false;
    }
    buf[read] = '\0';
    // 형식: "host_id\nagent_token\n".
    std::string content(buf);
    size_t nl = content.find('\n');
    if (nl == std::string::npos) return false;
    host_.hostId = content.substr(0, nl);
    std::string rest = content.substr(nl + 1);
    size_t nl2 = rest.find('\n');
    std::string token = (nl2 == std::string::npos) ? rest : rest.substr(0, nl2);
    if (host_.hostId.empty() || token.empty()) return false;
    transport_->SetAuthToken(token);
    return true;
}

bool ServiceApp::SaveState() {
    UniqueFileHandle f(CreateFileW(StateFilePath().c_str(), GENERIC_WRITE, 0, nullptr,
                                   CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!f.valid()) return false;
    std::string content = host_.hostId + "\n" + savedToken_ + "\n";
    DWORD written = 0;
    return WriteFile(f.get(), content.data(), (DWORD)content.size(), &written, nullptr) &&
           written == content.size();
}

// 로컬 컴퓨터 이름(UTF-8). 실패 시 빈 문자열.
static std::string LocalHostnameUtf8() {
    wchar_t nameW[256];
    DWORD nameLen = _countof(nameW);  // 버퍼 크기 명시적 체크
    if (!GetComputerNameW(nameW, &nameLen)) {
        return std::string();
    }
    int need = WideCharToMultiByte(CP_UTF8, 0, nameW, -1, nullptr, 0, nullptr, nullptr);
    if (need <= 1) {
        return std::string();
    }
    std::string n(static_cast<size_t>(need - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, nameW, -1, &n[0], need, nullptr, nullptr);
    return n;
}

bool ServiceApp::EnrollOrLoad() {
    // hostname/센서 버전은 상태 파일에 없으므로 등록·로드 어느 경로든 여기서 채운다.
    // (이전에는 로드 경로가 비워 두어 모든 이벤트의 hostname 이 "" 로 전송됐다.)
    host_.hostname = LocalHostnameUtf8();
    host_.sensorVersion = PAW_SENSOR_VERSION;

    if (LoadState()) {
        PAW_LOG_INFO("loaded saved host_id=%s hostname=%s", host_.hostId.c_str(), host_.hostname.c_str());
        return true;
    }
    // 신규 등록.
    EnrollRequest req;
    req.enroll_token = config_.enrollToken;
    req.hostname = host_.hostname;
    req.os = "Windows";
    req.ip = "";  // 선택
    req.sensor_version = PAW_SENSOR_VERSION;

    EnrollReply reply;
    TransportResult r = transport_->Enroll(req, reply);
    if (!r.ok) {
        PAW_LOG_ERROR("enroll failed: %s (http=%d)", r.error.c_str(), r.httpStatus);
        return false;
    }
    host_.hostId = reply.host_id;
    savedToken_ = reply.agent_token;
    transport_->SetAuthToken(reply.agent_token);
    SaveState();
    PAW_LOG_INFO("enrolled host_id=%s", host_.hostId.c_str());
    return true;
}

// 현재 Unix epoch ns(이벤트 timestamp_utc 와 같은 기준).
static int64_t NowUnixNs() {
    FILETIME ft{};
    GetSystemTimePreciseAsFileTime(&ft);
    ULARGE_INTEGER u{};
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    const int64_t EPOCH_DIFF_100NS = 116444736000000000LL;  // 1601→1970
    return (static_cast<int64_t>(u.QuadPart) - EPOCH_DIFF_100NS) * 100;
}

bool ServiceApp::SendStoredBatch(const std::vector<StoredEvent>& rows) {
    if (rows.empty()) return true;
    std::string body = "{\"events\":[";
    for (size_t i = 0; i < rows.size(); ++i) {
        if (i) body += ",";
        body += rows[i].body;
    }
    body += "],\"dropped\":0}";  // 유실은 heartbeat 의 dropped 로 보고
    TransportResult r = transport_->SendRawEvents(body);
    if (!r.ok) {
        return false;  // 오프라인 등: 행은 미업로드로 남아 다음 주기에 재시도
    }
    std::vector<int64_t> seqs;
    seqs.reserve(rows.size());
    for (const auto& row : rows) seqs.push_back(row.seq);
    store_->MarkUploaded(seqs);
    return true;
}

void ServiceApp::UploadOnce(const CollectionBlock& cfg) {
    const int64_t nowNs = NowUnixNs();

    // 1) 모드별 미업로드 선별(한 번에 최대 4 배치 = 드레인 속도 제한).
    for (int round = 0; round < 4; ++round) {
        auto rows = store_->FetchUnuploaded(cfg.uploadMode, config_.batchMaxEvents);
        if (rows.empty()) break;
        if (!SendStoredBatch(rows)) return;  // 오프라인 → 이번 주기 포기
        // 방금 올린 T0 의 문맥 추적 등록(뒤 창이 닫힐 때까지 T2 를 따라 올린다).
        for (const auto& r : rows) {
            if (r.tier != Tier::Alert || r.processGuid.empty()) continue;
            if (pendingContexts_.size() >= 64) {
                pendingContexts_.erase(pendingContexts_.begin());  // 과밀 시 가장 오래된 것 포기
            }
            PendingContext pc;
            pc.guid = r.processGuid;
            pc.parentGuid = r.parentGuid;
            pc.t0Ns = r.tsNs;
            // 플러시 지연 여유 5초를 더해 창을 닫는다.
            pc.deadlineNs = r.tsNs + (static_cast<int64_t>(cfg.contextAfterSec) + 5) * 1000000000ll;
            pendingContexts_.push_back(std::move(pc));
        }
        if (rows.size() < config_.batchMaxEvents) break;
    }

    // 2) T0 문맥(T2) 업로드. full 모드에서는 1)이 이미 전부 올리므로 조회 결과가 비어 자연 소멸.
    for (auto it = pendingContexts_.begin(); it != pendingContexts_.end();) {
        auto rows = store_->FetchContext(it->guid, it->parentGuid, it->t0Ns,
                                         cfg.contextBeforeSec, cfg.contextAfterSec,
                                         config_.batchMaxEvents);
        if (!rows.empty() && !SendStoredBatch(rows)) {
            return;  // 오프라인: 목록 유지, 다음 주기 재시도
        }
        if (nowNs > it->deadlineNs) {
            it = pendingContexts_.erase(it);  // 창 닫힘
        } else {
            ++it;
        }
    }
}

void ServiceApp::SenderThread() {
    HANDLE waits[2] = { stopEvent_.get(), uploadWakeEvent_.get() };
    ULONGLONG lastUploadMs = 0;
    ULONGLONG lastCleanupMs = GetTickCount64();

    while (running_) {
        // 1초 틱(버퍼 플러시 주기) 또는 T0 웨이크.
        const DWORD rc = WaitForMultipleObjects(2, waits, FALSE, config_.batchFlushMs);
        if (!running_) break;
        const bool alertWake = (rc == WAIT_OBJECT_0 + 1);

        // 1) 메모리 버퍼 → DB 한 트랜잭션. 2단계 보강(sha256 등)은 여기서.
        store_->FlushPending([this](Event& ev) { enricher_->Enrich(ev); });

        auto cfg = collectionCfg_;  // 시작 시 1회 설정(스레드 기동 전) → 복사 없이 읽기 안전
        if (!cfg) continue;

        // 2) 업로드: 주기 도래 또는 T0 즉시.
        const ULONGLONG nowMs = GetTickCount64();
        if (alertWake || nowMs - lastUploadMs >= cfg->uploadIntervalMs) {
            lastUploadMs = nowMs;
            UploadOnce(*cfg);
        }

        // 3) 정리: 10분마다 보관 기간·용량 상한 적용.
        if (nowMs - lastCleanupMs >= 600000) {
            lastCleanupMs = nowMs;
            store_->Cleanup(cfg->retentionHours, cfg->contextRetentionHours,
                            cfg->dbMaxBytes, NowUnixNs());
        }
    }

    // 종료 전 남은 버퍼를 DB 로(다음 기동 때 업로드).
    store_->FlushPending([this](Event& ev) { enricher_->Enrich(ev); });
}

void ServiceApp::HeartbeatThread() {
    while (running_) {
        WaitForSingleObject(stopEvent_.get(), config_.heartbeatMs);
        if (!running_) break;
        Heartbeat hb;
        hb.host_id = host_.hostId;
        hb.sensor_version = host_.sensorVersion;
        hb.driver_ok = collector_ && collector_->DriverOk();
        // queue_len = 로컬 DB 의 미업로드 행 수.
        hb.queue_len = store_ ? static_cast<uint32_t>(store_->UnuploadedCount()) : 0;
        // dropped = 드라이버 링 유실 + 저장소 유실(버퍼 상한·커밋 실패) 누계.
        hb.dropped = static_cast<uint32_t>(
            (collector_ ? collector_->DroppedCount() : 0) +
            (store_ ? store_->DroppedCount() : 0));
        hb.isolated = isolated_;
        // 수집 등급 통계(누계) 첨부.
        {
            TierStats st = classifier_.Snapshot();
            hb.tier_alert = st.byTier[static_cast<int>(Tier::Alert)];
            hb.tier_core = st.byTier[static_cast<int>(Tier::Core)];
            hb.tier_context = st.byTier[static_cast<int>(Tier::Context)];
            hb.tier_dropped = st.byTier[static_cast<int>(Tier::Drop)];
            hb.dropped_by_type.assign(st.droppedByType.begin(), st.droppedByType.end());
        }
        TransportResult r = transport_->SendHeartbeat(hb);
        if (!r.ok) {
            PAW_LOG_WARN("heartbeat failed: %s", r.error.c_str());
        }
    }
}

void ServiceApp::CommandPollThread() {
    while (running_) {
        WaitForSingleObject(stopEvent_.get(), config_.commandPollMs);
        if (!running_) break;

        // 로컬 자동 대응 결과 보고(대기열). 실패분은 다음 주기에 재시도.
        FlushLocalResults();

        std::vector<Command> commands;
        TransportResult r = transport_->PollCommands(host_.hostId, commands);
        if (!r.ok) continue;

        for (const auto& cmd : commands) {
            // ACK 보고.
            CommandResult ack;
            ack.command_id = cmd.command_id;
            ack.state = "ACKED";
            transport_->SendResult(ack);

            // 실행 후 결과 보고.
            CommandResult res = responder_->Execute(cmd);
            // 격리 상태 추적(하트비트 반영).
            if (res.state == "DONE") {
                if (cmd.type == "ISOLATE_HOST") isolated_ = true;
                if (cmd.type == "UNISOLATE_HOST") isolated_ = false;
            }
            transport_->SendResult(res);
            PAW_LOG_INFO("command %s type=%s -> %s (%s)", cmd.command_id.c_str(),
                         cmd.type.c_str(), res.state.c_str(), res.message.c_str());
        }
    }
}

void ServiceApp::Run() {
    running_ = true;

    // 1) 설정 + 로깅.
    config_.LoadDefaultsAndOverrides();
    InitLogging(config_.logPath, LogLevel::INFO);
    PAW_LOG_INFO("PawSensor starting, server=%s", config_.serverBaseUrl.c_str());

    // 2) 구성 요소 생성.
    transport_ = std::make_unique<HttpTransport>(config_.serverBaseUrl);
    enricher_ = std::make_unique<Enricher>();
    enricher_->Initialize();  // 장치 경로 맵(\Device\HarddiskVolumeN → X:) 준비
    collector_ = std::make_unique<Collector>();
    etw_ = std::make_unique<EtwConsumer>();
    responder_ = std::make_unique<Responder>();
    store_ = std::make_unique<EventStore>();
    localRules_ = std::make_unique<LocalRules>();

    responder_->Init(config_.serverPublicKeyB64, config_.stateDir);
    localRules_->Load(config_.localRulesPaths);  // 실패해도 룰 없이 계속

    // 로컬 이벤트 저장소(SQLite WAL). 실패 시 이벤트는 유실되고 heartbeat dropped 로 드러난다.
    {
        std::string storeErr;
        if (!store_->Open(config_.stateDir + L"\\events.db", storeErr)) {
            PAW_LOG_ERROR("event store open failed: %s (events will be dropped)", storeErr.c_str());
        } else {
            PAW_LOG_INFO("event store ready: %u unuploaded rows carried over",
                         static_cast<unsigned>(store_->UnuploadedCount()));
        }
    }

    // 수집 등급 설정: 번들의 collection 블록(없으면 내장 기본값). 번들 수명에 묶인 별칭 포인터.
    if (auto bundle = localRules_->Bundle()) {
        collectionCfg_ = std::shared_ptr<const CollectionBlock>(bundle, &bundle->collection);
    } else {
        auto def = std::make_shared<CollectionBlock>();
        def->LoadDefaults();
        collectionCfg_ = def;
    }
    classifier_.SetBlock(collectionCfg_);
    PAW_LOG_INFO("collection tiers active: types=%zu suppress=%zu upload=%s interval=%ums%s",
                 collectionCfg_->tierByType.size(), collectionCfg_->suppress.size(),
                 collectionCfg_->uploadMode == UploadMode::AlertOnly ? "alert_only"
                 : collectionCfg_->uploadMode == UploadMode::Full ? "full" : "core",
                 collectionCfg_->uploadIntervalMs,
                 localRules_->Bundle() ? "" : " (built-in defaults, no bundle)");

    // 3) 자기 보호(자동 재시작 등록).
    SelfProtect::ConfigureAutoRestart(PAW_SERVICE_NAME);

    ReportStatus(SERVICE_START_PENDING, NO_ERROR, 3000);

    // 4) 등록/자격 로드.
    if (!EnrollOrLoad()) {
        PAW_LOG_ERROR("enroll/load failed; continuing with local collection only");
    }
    enricher_->SetHostIdentity(host_);

    // 5) 수집 시작(드라이버 + ETW).
    auto sink = [this](Event&& ev) { OnEvent(std::move(ev)); };
    if (collector_->Connect()) {
        collector_->Start(sink);
    } else {
        PAW_LOG_WARN("driver collector not connected (driver not loaded?)");
    }
    etw_->Start(sink);

    // 6) 파이프라인 스레드 기동.
    senderThread_ = std::thread([this] { SenderThread(); });
    heartbeatThread_ = std::thread([this] { HeartbeatThread(); });
    commandThread_ = std::thread([this] { CommandPollThread(); });

    ReportStatus(SERVICE_RUNNING, NO_ERROR, 0);
    PAW_LOG_INFO("PawSensor running");

    // 7) 정지 신호 대기.
    WaitForSingleObject(stopEvent_.get(), INFINITE);

    // 8) 정리(역순).
    ReportStatus(SERVICE_STOP_PENDING, NO_ERROR, 5000);
    running_ = false;
    SetEvent(stopEvent_.get());

    if (collector_) collector_->Stop();
    if (etw_) etw_->Stop();
    if (senderThread_.joinable()) senderThread_.join();
    if (heartbeatThread_.joinable()) heartbeatThread_.join();
    if (commandThread_.joinable()) commandThread_.join();

    PAW_LOG_INFO("PawSensor stopped");
    ShutdownLogging();
    ReportStatus(SERVICE_STOPPED, NO_ERROR, 0);
}

}  // namespace pawprint

// ── SCM 콜백(C 링키지 불필요, 전역 함수) ───────────────────────────────────
using namespace pawprint;

static VOID WINAPI ServiceCtrlHandler(DWORD control) {
    switch (control) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            ServiceApp::Instance().ReportStatus(SERVICE_STOP_PENDING, NO_ERROR, 5000);
            ServiceApp::Instance().RequestStop();
            break;
        default:
            break;
    }
}

static VOID WINAPI ServiceMain(DWORD argc, LPWSTR* argv) {
    UNREFERENCED_PARAMETER(argc);
    UNREFERENCED_PARAMETER(argv);

    SERVICE_STATUS_HANDLE handle =
        RegisterServiceCtrlHandlerW(PAW_SERVICE_NAME, ServiceCtrlHandler);
    if (handle == nullptr) {
        return;
    }
    ServiceApp::Instance().SetStatusHandle(handle);
    ServiceApp::Instance().Run();
}

int wmain(int argc, wchar_t** argv) {
    // 콘솔 디버그 모드: "--console" 인자로 SCM 없이 직접 실행.
    if (argc >= 2 && wcscmp(argv[1], L"--console") == 0) {
        ServiceApp::Instance().Run();
        return 0;
    }

    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(PAW_SERVICE_NAME), ServiceMain },
        { nullptr, nullptr }
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        // SCM 외부에서 실행된 경우(디버그).
        return static_cast<int>(GetLastError());
    }
    return 0;
}
