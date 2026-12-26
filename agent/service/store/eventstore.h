// store/eventstore.h
// 로컬 이벤트 저장소(SQLite WAL). docs/COLLECTION_TIERS.md §6.
// 흐름: Append(수집 스레드, 메모리 버퍼) → FlushPending(업로더 스레드, 1초마다 한 트랜잭션)
//       → FetchUnuploaded/FetchContext(업로드 선별) → MarkUploaded → Cleanup(보관·용량).
// SQLite 접근은 업로더 스레드 하나로 제한한다(Append 는 버퍼만 만진다).
#pragma once

#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "../../common/contract.h"
#include "../localrules/matcher.h"  // Tier, UploadMode

struct sqlite3;
struct sqlite3_stmt;

namespace pawprint {

// 업로드 선별 결과 한 행.
struct StoredEvent {
    int64_t seq = 0;            // ROWID(업로드 플래그 갱신용)
    Tier tier = Tier::Core;
    int64_t tsNs = 0;
    std::string processGuid;
    std::string parentGuid;
    std::string body;           // {"common":...,"fields":...} JSON(전송 본문 그대로)
};

class EventStore {
public:
    EventStore() = default;
    ~EventStore();
    EventStore(const EventStore&) = delete;
    EventStore& operator=(const EventStore&) = delete;

    // DB 열기 + 스키마 준비. 실패 시 false + err.
    bool Open(const std::wstring& dbPath, std::string& err);
    void Close();
    bool IsOpen() const { return db_ != nullptr; }

    // 이벤트 1건 버퍼 적재(어느 스레드나). 버퍼 상한(기본 2만) 초과분은 드롭 카운트.
    void Append(Event&& ev, Tier tier);

    // 버퍼 → 한 트랜잭션 커밋(업로더 스레드 전용). enrich 는 커밋 직전 2단계 보강
    // (sha256 등 비싼 작업을 수집 스레드 밖에서). 커밋 행 수를 돌려준다.
    size_t FlushPending(const std::function<void(Event&)>& enrich);

    // 모드별 미업로드 행 선별(seq 오름차순, 최대 maxRows).
    //   AlertOnly: tier=alert / Core: alert+core / Full: 전부.
    std::vector<StoredEvent> FetchUnuploaded(UploadMode mode, size_t maxRows);

    // T0 문맥 조회: process_guid 가 (alertGuid, alertParentGuid) 중 하나인 미업로드 context 행을
    // [t0-beforeSec, t0+afterSec] 창에서 선별.
    std::vector<StoredEvent> FetchContext(const std::string& alertGuid,
                                          const std::string& alertParentGuid,
                                          int64_t t0Ns, uint32_t beforeSec, uint32_t afterSec,
                                          size_t maxRows);

    // 업로드 성공 행 플래그.
    void MarkUploaded(const std::vector<int64_t>& seqs);

    // 정리: 업로드됨 + retentionHours 경과 행 삭제, 미업로드 T2 는 contextRetentionHours 경과 시
    // 삭제, DB 가 dbMaxBytes 초과면 오래된 것부터 삭제.
    void Cleanup(uint32_t retentionHours, uint32_t contextRetentionHours,
                 uint64_t dbMaxBytes, int64_t nowNs);

    // 미업로드 행 수(하트비트 queue_len 용).
    uint64_t UnuploadedCount();

    // 저장 실패 등으로 잃은 이벤트 수(누계). 전송 본문의 dropped 에 합산.
    uint64_t DroppedCount() const;

private:
    struct PendingRow {
        Event ev;
        Tier tier;
    };

    bool Exec(const char* sql, std::string* err = nullptr);

    sqlite3* db_ = nullptr;

    mutable std::mutex pendingMutex_;
    std::vector<PendingRow> pending_;
    uint64_t dropped_ = 0;  // pendingMutex_ 보호

    static constexpr size_t PENDING_MAX = 20000;  // 버퍼 상한(플러시 1초 기준 넉넉)
};

}  // namespace pawprint
