// store/eventstore.cpp
// eventstore.h 구현. SQLite 접근은 전부 이 파일 안에서만(헤더는 전방 선언만).
#include "eventstore.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <utility>

#include "sqlite3.h"

#include "../../common/json_writer.h"
#include "../../common/logging.h"

namespace pawprint {

namespace {

// std::wstring 경로 → UTF-8(sqlite3_open_v2 는 UTF-8 경로).
std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int need = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return std::string();
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &out[0], need, nullptr, nullptr);
    return out;
}

// 이벤트 1건 → 전송 본문 JSON({"common":...,"fields":...}).
std::string SerializeEvent(const Event& ev) {
    JsonWriter w;
    ev.WriteTo(w);
    return w.str();
}

// prepare+바인딩 실수 방지용 RAII.
class Stmt {
public:
    Stmt(sqlite3* db, const char* sql) {
        if (sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr) != SQLITE_OK) {
            stmt_ = nullptr;
        }
    }
    ~Stmt() {
        if (stmt_) sqlite3_finalize(stmt_);
    }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    sqlite3_stmt* get() const { return stmt_; }
    bool valid() const { return stmt_ != nullptr; }

private:
    sqlite3_stmt* stmt_ = nullptr;
};

constexpr int64_t NS_PER_SEC = 1000000000ll;

}  // namespace

EventStore::~EventStore() {
    Close();
}

bool EventStore::Exec(const char* sql, std::string* err) {
    char* msg = nullptr;
    if (sqlite3_exec(db_, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
        if (err) *err = msg ? msg : "unknown sqlite error";
        if (msg) sqlite3_free(msg);
        return false;
    }
    return true;
}

bool EventStore::Open(const std::wstring& dbPath, std::string& err) {
    Close();
    const std::string pathUtf8 = WideToUtf8(dbPath);
    if (pathUtf8.empty()) {
        err = "db path conversion failed";
        return false;
    }
    // FULLMUTEX: 접근은 업로더 스레드 하나로 설계했지만 방어적으로 직렬화 모드.
    int rc = sqlite3_open_v2(pathUtf8.c_str(), &db_,
                             SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                             nullptr);
    if (rc != SQLITE_OK) {
        err = db_ ? sqlite3_errmsg(db_) : "sqlite3_open_v2 failed";
        Close();
        return false;
    }
    // auto_vacuum 은 테이블 생성 전에 설정해야 효과가 있다(용량 상한 삭제 후 파일 축소용).
    if (!Exec("PRAGMA auto_vacuum=INCREMENTAL;", &err) ||
        !Exec("PRAGMA journal_mode=WAL;", &err) ||
        !Exec("PRAGMA synchronous=NORMAL;", &err) ||
        !Exec("CREATE TABLE IF NOT EXISTS events("
              "  seq INTEGER PRIMARY KEY AUTOINCREMENT,"
              "  ts_ns INTEGER NOT NULL,"
              "  event_type TEXT NOT NULL,"
              "  pid INTEGER NOT NULL,"
              "  process_guid TEXT NOT NULL DEFAULT '',"
              "  parent_guid TEXT NOT NULL DEFAULT '',"
              "  tier INTEGER NOT NULL,"
              "  uploaded INTEGER NOT NULL DEFAULT 0,"
              "  body TEXT NOT NULL);", &err) ||
        !Exec("CREATE INDEX IF NOT EXISTS idx_upload ON events(uploaded, tier, seq);", &err) ||
        !Exec("CREATE INDEX IF NOT EXISTS idx_guid_ts ON events(process_guid, ts_ns);", &err) ||
        !Exec("CREATE INDEX IF NOT EXISTS idx_ts ON events(ts_ns);", &err)) {
        Close();
        return false;
    }
    return true;
}

void EventStore::Close() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

void EventStore::Append(Event&& ev, Tier tier) {
    std::lock_guard<std::mutex> lock(pendingMutex_);
    if (!db_ || pending_.size() >= PENDING_MAX) {
        dropped_++;
        return;
    }
    pending_.push_back(PendingRow{std::move(ev), tier});
}

size_t EventStore::FlushPending(const std::function<void(Event&)>& enrich) {
    if (!db_) return 0;
    std::vector<PendingRow> batch;
    {
        std::lock_guard<std::mutex> lock(pendingMutex_);
        batch.swap(pending_);
    }
    if (batch.empty()) return 0;

    // 2단계 보강(sha256 등)은 커밋 직전, 업로더 스레드에서.
    if (enrich) {
        for (auto& row : batch) enrich(row.ev);
    }

    if (!Exec("BEGIN;")) {
        // 트랜잭션조차 못 열면 이번 배치는 잃는다(카운트만).
        std::lock_guard<std::mutex> lock(pendingMutex_);
        dropped_ += batch.size();
        return 0;
    }
    Stmt ins(db_, "INSERT INTO events(ts_ns, event_type, pid, process_guid, parent_guid, tier, body)"
                  " VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7);");
    size_t written = 0;
    if (ins.valid()) {
        for (const auto& row : batch) {
            const Event& ev = row.ev;
            const std::string body = SerializeEvent(ev);
            sqlite3_reset(ins.get());
            sqlite3_bind_int64(ins.get(), 1, ev.common.timestamp_utc);
            sqlite3_bind_text(ins.get(), 2, ev.common.event_type.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(ins.get(), 3, ev.common.pid);
            sqlite3_bind_text(ins.get(), 4, ev.common.process_guid.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(ins.get(), 5, ev.common.parent_process_guid.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int(ins.get(), 6, static_cast<int>(row.tier));
            sqlite3_bind_text(ins.get(), 7, body.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(ins.get()) == SQLITE_DONE) {
                written++;
            }
        }
    }
    if (!Exec("COMMIT;")) {
        Exec("ROLLBACK;");
        written = 0;
    }
    if (written < batch.size()) {
        std::lock_guard<std::mutex> lock(pendingMutex_);
        dropped_ += batch.size() - written;
        PAW_LOG_WARN("event store flush lost %zu rows: %s",
                     batch.size() - written, sqlite3_errmsg(db_));
    }
    return written;
}

std::vector<StoredEvent> EventStore::FetchUnuploaded(UploadMode mode, size_t maxRows) {
    std::vector<StoredEvent> out;
    if (!db_) return out;
    // tier 조건: AlertOnly=alert(0) / Core=alert+core(<=1) / Full=전부(<=2).
    int maxTier = 0;
    if (mode == UploadMode::Core) maxTier = 1;
    if (mode == UploadMode::Full) maxTier = 2;

    Stmt sel(db_, "SELECT seq, tier, ts_ns, process_guid, parent_guid, body FROM events"
                  " WHERE uploaded=0 AND tier<=?1 ORDER BY seq LIMIT ?2;");
    if (!sel.valid()) return out;
    sqlite3_bind_int(sel.get(), 1, maxTier);
    sqlite3_bind_int64(sel.get(), 2, static_cast<int64_t>(maxRows));
    while (sqlite3_step(sel.get()) == SQLITE_ROW) {
        StoredEvent e;
        e.seq = sqlite3_column_int64(sel.get(), 0);
        e.tier = static_cast<Tier>(sqlite3_column_int(sel.get(), 1));
        e.tsNs = sqlite3_column_int64(sel.get(), 2);
        const unsigned char* g = sqlite3_column_text(sel.get(), 3);
        const unsigned char* p = sqlite3_column_text(sel.get(), 4);
        const unsigned char* b = sqlite3_column_text(sel.get(), 5);
        if (g) e.processGuid = reinterpret_cast<const char*>(g);
        if (p) e.parentGuid = reinterpret_cast<const char*>(p);
        if (b) e.body = reinterpret_cast<const char*>(b);
        out.push_back(std::move(e));
    }
    return out;
}

std::vector<StoredEvent> EventStore::FetchContext(const std::string& alertGuid,
                                                  const std::string& alertParentGuid,
                                                  int64_t t0Ns, uint32_t beforeSec,
                                                  uint32_t afterSec, size_t maxRows) {
    std::vector<StoredEvent> out;
    if (!db_ || alertGuid.empty()) return out;
    const int64_t fromNs = t0Ns - static_cast<int64_t>(beforeSec) * NS_PER_SEC;
    const int64_t toNs = t0Ns + static_cast<int64_t>(afterSec) * NS_PER_SEC;

    Stmt sel(db_, "SELECT seq, tier, ts_ns, process_guid, parent_guid, body FROM events"
                  " WHERE uploaded=0 AND tier=?1 AND ts_ns BETWEEN ?2 AND ?3"
                  "   AND process_guid IN (?4, ?5) ORDER BY seq LIMIT ?6;");
    if (!sel.valid()) return out;
    sqlite3_bind_int(sel.get(), 1, static_cast<int>(Tier::Context));
    sqlite3_bind_int64(sel.get(), 2, fromNs);
    sqlite3_bind_int64(sel.get(), 3, toNs);
    sqlite3_bind_text(sel.get(), 4, alertGuid.c_str(), -1, SQLITE_TRANSIENT);
    // 부모 guid 가 비면 매칭 불가능한 더미 값으로(빈 문자열 guid 행과 매칭되는 일 방지).
    sqlite3_bind_text(sel.get(), 5, alertParentGuid.empty() ? "-" : alertParentGuid.c_str(),
                      -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(sel.get(), 6, static_cast<int64_t>(maxRows));
    while (sqlite3_step(sel.get()) == SQLITE_ROW) {
        StoredEvent e;
        e.seq = sqlite3_column_int64(sel.get(), 0);
        e.tier = static_cast<Tier>(sqlite3_column_int(sel.get(), 1));
        e.tsNs = sqlite3_column_int64(sel.get(), 2);
        const unsigned char* g = sqlite3_column_text(sel.get(), 3);
        const unsigned char* p = sqlite3_column_text(sel.get(), 4);
        const unsigned char* b = sqlite3_column_text(sel.get(), 5);
        if (g) e.processGuid = reinterpret_cast<const char*>(g);
        if (p) e.parentGuid = reinterpret_cast<const char*>(p);
        if (b) e.body = reinterpret_cast<const char*>(b);
        out.push_back(std::move(e));
    }
    return out;
}

void EventStore::MarkUploaded(const std::vector<int64_t>& seqs) {
    if (!db_ || seqs.empty()) return;
    // 정수 ROWID 만 들어가므로 문자열 조립이 안전하다.
    std::string sql = "UPDATE events SET uploaded=1 WHERE seq IN (";
    for (size_t i = 0; i < seqs.size(); ++i) {
        if (i) sql += ",";
        sql += std::to_string(seqs[i]);
    }
    sql += ");";
    std::string err;
    if (!Exec(sql.c_str(), &err)) {
        PAW_LOG_WARN("event store mark uploaded failed: %s", err.c_str());
    }
}

void EventStore::Cleanup(uint32_t retentionHours, uint32_t contextRetentionHours,
                         uint64_t dbMaxBytes, int64_t nowNs) {
    if (!db_) return;
    // 1) 업로드됨 + 보관 기간 경과 삭제.
    const int64_t cutoff = nowNs - static_cast<int64_t>(retentionHours) * 3600 * NS_PER_SEC;
    {
        Stmt del(db_, "DELETE FROM events WHERE uploaded=1 AND ts_ns < ?1;");
        if (del.valid()) {
            sqlite3_bind_int64(del.get(), 1, cutoff);
            sqlite3_step(del.get());
        }
    }
    // 1-b) 미업로드 T2(문맥) 만료 삭제. 문맥 창이 지난 T2 는 조사 명령 외 쓸 일이 없는데
    //      기존에는 용량 상한까지 무한 보관됐다(11-09 실측: 4일 전 행 잔존, 미업로드의 95%).
    {
        const int64_t ctxCutoff =
            nowNs - static_cast<int64_t>(contextRetentionHours) * 3600 * NS_PER_SEC;
        Stmt del(db_, "DELETE FROM events WHERE uploaded=0 AND tier=?1 AND ts_ns < ?2;");
        if (del.valid()) {
            sqlite3_bind_int(del.get(), 1, static_cast<int>(Tier::Context));
            sqlite3_bind_int64(del.get(), 2, ctxCutoff);
            sqlite3_step(del.get());
        }
    }
    // 2) 용량 상한: page_count*page_size 가 초과하면 오래된 것부터 10% 삭제.
    {
        Stmt q(db_, "SELECT page_count*page_size FROM pragma_page_count(), pragma_page_size();");
        int64_t bytes = 0;
        if (q.valid() && sqlite3_step(q.get()) == SQLITE_ROW) {
            bytes = sqlite3_column_int64(q.get(), 0);
        }
        if (bytes > 0 && static_cast<uint64_t>(bytes) > dbMaxBytes) {
            Exec("DELETE FROM events WHERE seq IN"
                 " (SELECT seq FROM events ORDER BY seq"
                 "  LIMIT (SELECT COUNT(*)/10 + 1 FROM events));");
            PAW_LOG_WARN("event store over size limit (%lld bytes), trimmed oldest 10%%",
                         static_cast<long long>(bytes));
        }
    }
    // 3) 빈 페이지 반환(auto_vacuum=INCREMENTAL).
    Exec("PRAGMA incremental_vacuum;");
}

uint64_t EventStore::UnuploadedCount() {
    if (!db_) return 0;
    Stmt q(db_, "SELECT COUNT(*) FROM events WHERE uploaded=0;");
    if (q.valid() && sqlite3_step(q.get()) == SQLITE_ROW) {
        return static_cast<uint64_t>(sqlite3_column_int64(q.get(), 0));
    }
    return 0;
}

uint64_t EventStore::DroppedCount() const {
    std::lock_guard<std::mutex> lock(pendingMutex_);
    return dropped_;
}

}  // namespace pawprint
