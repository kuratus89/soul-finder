#include "soulfinder/storage.hpp"
#include "soulfinder/security.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <stdexcept>
#include <sys/stat.h>

namespace soulfinder {

Bytecode encode_bytecode(uint64_t id) {
    Bytecode out;
    do {
        uint8_t byte = static_cast<uint8_t>(id & 0x7F);
        id >>= 7;
        if (id != 0) byte |= 0x80;
        out.push_back(byte);
    } while (id != 0);
    return out;
}

std::string bytecode_to_hex(const Bytecode& bc) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(2 + bc.size() * 2);
    out += "0x";
    for (uint8_t b : bc) {
        out.push_back(hex[(b >> 4) & 0xF]);
        out.push_back(hex[b & 0xF]);
    }
    return out;
}

namespace {

std::string normalize_word(const std::string& w) {
    std::string out;
    out.reserve(w.size());
    for (unsigned char c : w) {
        if (!std::isspace(c)) {
            out.push_back(static_cast<char>(std::tolower(c)));
        }
    }
    return out;
}

Bytecode col_blob(sqlite3_stmt* stmt, int idx) {
    const void* data = sqlite3_column_blob(stmt, idx);
    int bytes = sqlite3_column_bytes(stmt, idx);
    if (!data || bytes <= 0) return {};
    const auto* ptr = static_cast<const uint8_t*>(data);
    return Bytecode(ptr, ptr + bytes);
}

std::string col_text(sqlite3_stmt* stmt, int idx) {
    const unsigned char* txt = sqlite3_column_text(stmt, idx);
    return txt ? reinterpret_cast<const char*>(txt) : "";
}

SiteRecord read_site_row(sqlite3_stmt* stmt) {
    SiteRecord s;
    s.id = sqlite3_column_int64(stmt, 0);
    s.url = col_text(stmt, 1);
    s.host = col_text(stmt, 2);
    s.is_onion = sqlite3_column_int(stmt, 3) != 0;
    s.status = col_text(stmt, 4);
    s.http_code = sqlite3_column_int(stmt, 5);
    s.latency_ms = sqlite3_column_int(stmt, 6);
    s.title = col_text(stmt, 7);
    s.meta_description = col_text(stmt, 8);
    s.server_header = col_text(stmt, 9);
    s.onion_location = col_text(stmt, 10);
    s.content_type = col_text(stmt, 11);
    s.content_hash = col_text(stmt, 12);
    s.depth = sqlite3_column_int(stmt, 13);
    s.discovery_source = col_text(stmt, 14);
    s.parent_url = col_text(stmt, 15);
    s.artifacts_json = col_text(stmt, 16);
    s.first_seen = col_text(stmt, 17);
    s.last_checked = col_text(stmt, 18);
    s.fail_count = sqlite3_column_int(stmt, 19);
    return s;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

} // namespace

Storage::Storage(const std::string& db_path) {
    int rc = sqlite3_open_v2(
        db_path.c_str(),
        &db_,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
        nullptr
    );
    if (rc != SQLITE_OK) {
        std::string err = db_ ? sqlite3_errmsg(db_) : "unknown sqlite error";
        if (db_) sqlite3_close(db_);
        throw std::runtime_error("Failed to open SQLite DB: " + err);
    }
    ::chmod(db_path.c_str(), 0600);
    sqlite3_busy_timeout(db_, 5000);
    init_schema();

    if (sqlite3_open_v2(db_path.c_str(), &read_db_,
                        SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nullptr) == SQLITE_OK) {
        sqlite3_busy_timeout(read_db_, 2000);
        sqlite3_exec(read_db_, "PRAGMA cache_size=-131072;", nullptr, nullptr, nullptr);
        sqlite3_exec(read_db_, "PRAGMA mmap_size=1073741824;", nullptr, nullptr, nullptr);
        sqlite3_exec(read_db_, "PRAGMA temp_store=MEMORY;", nullptr, nullptr, nullptr);
    } else {
        read_db_ = nullptr;
    }
}

Storage::~Storage() {
    if (read_db_) {
        sqlite3_close(read_db_);
        read_db_ = nullptr;
    }
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

void Storage::exec_sql(const char* sql) {
    char* err = nullptr;
    int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::string msg = err ? err : "sqlite exec error";
        sqlite3_free(err);
        throw std::runtime_error(msg);
    }
}

void Storage::init_schema() {
    std::lock_guard<std::mutex> lock(mu_);
    exec_sql("PRAGMA journal_mode=WAL;");
    exec_sql("PRAGMA synchronous=NORMAL;");
    exec_sql("PRAGMA cache_size=-524288;");       // 512 MB RAM page cache
    exec_sql("PRAGMA mmap_size=1073741824;");     // 1 GB memory-mapped I/O
    exec_sql("PRAGMA temp_store=MEMORY;");
    exec_sql("PRAGMA wal_autocheckpoint=20000;");
    exec_sql("PRAGMA journal_size_limit=268435456;");
    exec_sql("PRAGMA foreign_keys=ON;");

    exec_sql(R"SQL(
        CREATE TABLE IF NOT EXISTS sites (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT UNIQUE NOT NULL,
            host TEXT NOT NULL,
            is_onion INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'pending',
            http_code INTEGER NOT NULL DEFAULT 0,
            latency_ms INTEGER NOT NULL DEFAULT 0,
            title TEXT NOT NULL DEFAULT '',
            meta_description TEXT NOT NULL DEFAULT '',
            server_header TEXT NOT NULL DEFAULT '',
            onion_location TEXT NOT NULL DEFAULT '',
            content_type TEXT NOT NULL DEFAULT '',
            content_hash TEXT NOT NULL DEFAULT '',
            depth INTEGER NOT NULL DEFAULT 0,
            discovery_source TEXT NOT NULL DEFAULT '',
            parent_url TEXT NOT NULL DEFAULT '',
            artifacts_json TEXT NOT NULL DEFAULT '{}',
            first_seen TEXT NOT NULL DEFAULT (datetime('now')),
            last_checked TEXT NOT NULL DEFAULT '',
            fail_count INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_sites_status ON sites(status);
        CREATE INDEX IF NOT EXISTS idx_sites_host ON sites(host);
        CREATE INDEX IF NOT EXISTS idx_sites_onion ON sites(is_onion);

        CREATE TABLE IF NOT EXISTS crawl_queue (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT UNIQUE NOT NULL,
            host TEXT NOT NULL,
            is_onion INTEGER NOT NULL DEFAULT 0,
            stage TEXT NOT NULL DEFAULT 'seed',
            depth INTEGER NOT NULL DEFAULT 0,
            priority INTEGER NOT NULL DEFAULT 100,
            discovery_source TEXT NOT NULL DEFAULT '',
            parent_url TEXT NOT NULL DEFAULT '',
            state TEXT NOT NULL DEFAULT 'queued',
            attempts INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_queue_state_prio ON crawl_queue(state, priority DESC, id ASC);
        CREATE INDEX IF NOT EXISTS idx_queue_host_state ON crawl_queue(host, state, priority DESC, id ASC);

        CREATE TABLE IF NOT EXISTS site_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
            status TEXT NOT NULL,
            http_code INTEGER NOT NULL DEFAULT 0,
            latency_ms INTEGER NOT NULL DEFAULT 0,
            error_msg TEXT NOT NULL DEFAULT '',
            checked_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_checks_site ON site_checks(site_id, checked_at DESC);

        -- Central Keyword -> Binary Bytecode Registry (LEB128 varint BLOB)
        CREATE TABLE IF NOT EXISTS keyword_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code BLOB UNIQUE NOT NULL,
            word TEXT UNIQUE NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_kw_word ON keyword_entries(word);

        -- Stores each site_url as a child of a binary bytecode; PK prevents duplicate bytecode/keyword per website
        CREATE TABLE IF NOT EXISTS keyword_children (
            code BLOB NOT NULL REFERENCES keyword_entries(code) ON DELETE CASCADE,
            site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
            site_url TEXT NOT NULL,
            PRIMARY KEY (code, site_id)
        );
        CREATE INDEX IF NOT EXISTS idx_kw_children_site ON keyword_children(site_id);

        -- Stores ONLY binary bytecodes (never raw keywords) for each website
        CREATE TABLE IF NOT EXISTS site_keyword_codes (
            site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
            code BLOB NOT NULL REFERENCES keyword_entries(code) ON DELETE CASCADE,
            PRIMARY KEY (site_id, code)
        );
    )SQL");
    preload_caches_locked();
}

void Storage::preload_caches_locked() {
    std::lock_guard<std::mutex> mlk(mem_mu_);
    kw_cache_.clear();
    seen_queue_urls_.clear();
    host_queues_.clear();
    next_kw_id_ = 1;

    // 1. Load keyword -> bytecode cache
    {
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db_, "SELECT id, word, code FROM keyword_entries;", -1, &stmt, nullptr) == SQLITE_OK) {
            uint64_t max_id = 0;
            while (sqlite3_step(stmt) == SQLITE_ROW) {
                uint64_t id = static_cast<uint64_t>(sqlite3_column_int64(stmt, 0));
                if (id > max_id) max_id = id;
                std::string word = col_text(stmt, 1);
                Bytecode code = col_blob(stmt, 2);
                if (!word.empty() && !code.empty()) {
                    kw_cache_.emplace(std::move(word), std::move(code));
                }
            }
            next_kw_id_ = max_id + 1;
            sqlite3_finalize(stmt);
        }
    }

    // 2. Load known queue URLs for O(1) deduplication
    {
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db_, "SELECT url FROM crawl_queue;", -1, &stmt, nullptr) == SQLITE_OK) {
            while (sqlite3_step(stmt) == SQLITE_ROW) {
                seen_queue_urls_.insert(col_text(stmt, 0));
            }
            sqlite3_finalize(stmt);
        }
    }

    // 3. Load pending queued items into per-host RAM queues
    {
        const char* sql = R"SQL(
            SELECT id, url, host, is_onion, stage, depth, priority, discovery_source, parent_url, state, attempts
            FROM crawl_queue
            WHERE state = 'queued'
            ORDER BY priority DESC, id ASC;
        )SQL";
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
            while (sqlite3_step(stmt) == SQLITE_ROW) {
                QueueItem q;
                q.id = sqlite3_column_int64(stmt, 0);
                q.url = col_text(stmt, 1);
                q.host = col_text(stmt, 2);
                q.is_onion = sqlite3_column_int(stmt, 3) != 0;
                q.stage = col_text(stmt, 4);
                q.depth = sqlite3_column_int(stmt, 5);
                q.priority = sqlite3_column_int(stmt, 6);
                q.discovery_source = col_text(stmt, 7);
                q.parent_url = col_text(stmt, 8);
                q.state = "queued";
                q.attempts = sqlite3_column_int(stmt, 10);
                host_queues_[q.host].push_back(std::move(q));
            }
            sqlite3_finalize(stmt);
        }
    }

    // 4. Load per-host crawled page counts for O(1) page-limit checks
    host_crawled_counts_.clear();
    {
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db_, "SELECT host, COUNT(*) FROM sites GROUP BY host;", -1, &stmt, nullptr) == SQLITE_OK) {
            while (sqlite3_step(stmt) == SQLITE_ROW) {
                host_crawled_counts_[col_text(stmt, 0)] = sqlite3_column_int(stmt, 1);
            }
            sqlite3_finalize(stmt);
        }
    }
}

bool Storage::enqueue_url(const std::string& url,
                          const std::string& host,
                          bool is_onion,
                          const std::string& stage,
                          int depth,
                          int priority,
                          const std::string& discovery_source,
                          const std::string& parent_url) {
    {
        std::lock_guard<std::mutex> mlk(mem_mu_);
        if (seen_queue_urls_.find(url) != seen_queue_urls_.end()) {
            return false;
        }
    }
    std::lock_guard<std::mutex> lock(mu_);
    {
        std::lock_guard<std::mutex> mlk(mem_mu_);
        if (!seen_queue_urls_.insert(url).second) {
            return false;
        }
    }
    const char* sql = R"SQL(
        INSERT OR IGNORE INTO crawl_queue
        (url, host, is_onion, stage, depth, priority, discovery_source, parent_url, state)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued')
        RETURNING id;
    )SQL";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(stmt, 1, url.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, host.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 3, is_onion ? 1 : 0);
    sqlite3_bind_text(stmt, 4, stage.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 5, depth);
    sqlite3_bind_int(stmt, 6, priority);
    sqlite3_bind_text(stmt, 7, discovery_source.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, parent_url.c_str(), -1, SQLITE_TRANSIENT);
    int64_t qid = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        qid = sqlite3_column_int64(stmt, 0);
    }
    sqlite3_finalize(stmt);
    if (qid > 0) {
        QueueItem q;
        q.id = qid;
        q.url = url;
        q.host = host;
        q.is_onion = is_onion;
        q.stage = stage;
        q.depth = depth;
        q.priority = priority;
        q.discovery_source = discovery_source;
        q.parent_url = parent_url;
        q.state = "queued";
        std::lock_guard<std::mutex> mlk(mem_mu_);
        host_queues_[host].push_back(std::move(q));
        return true;
    }
    return false;
}

int Storage::enqueue_urls_batch(const std::vector<QueueCandidate>& items) {
    if (items.empty()) return 0;

    // Filter out already-seen URLs in O(1) RAM before acquiring SQLite write lock
    std::vector<const QueueCandidate*> fresh;
    fresh.reserve(items.size());
    {
        std::lock_guard<std::mutex> mlk(mem_mu_);
        for (const auto& it : items) {
            if (seen_queue_urls_.insert(it.url).second) {
                fresh.push_back(&it);
            }
        }
    }
    if (fresh.empty()) return 0;

    std::lock_guard<std::mutex> lock(mu_);
    exec_sql("BEGIN IMMEDIATE;");
    const char* sql = R"SQL(
        INSERT OR IGNORE INTO crawl_queue
        (url, host, is_onion, stage, depth, priority, discovery_source, parent_url, state)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued')
        RETURNING id;
    )SQL";
    sqlite3_stmt* stmt = nullptr;
    int inserted = 0;
    std::vector<QueueItem> new_items;
    new_items.reserve(fresh.size());
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        for (const auto* it : fresh) {
            sqlite3_reset(stmt);
            sqlite3_clear_bindings(stmt);
            sqlite3_bind_text(stmt, 1, it->url.c_str(), -1, SQLITE_STATIC);
            sqlite3_bind_text(stmt, 2, it->host.c_str(), -1, SQLITE_STATIC);
            sqlite3_bind_int(stmt, 3, it->is_onion ? 1 : 0);
            sqlite3_bind_text(stmt, 4, it->stage.c_str(), -1, SQLITE_STATIC);
            sqlite3_bind_int(stmt, 5, it->depth);
            sqlite3_bind_int(stmt, 6, it->priority);
            sqlite3_bind_text(stmt, 7, it->discovery_source.c_str(), -1, SQLITE_STATIC);
            sqlite3_bind_text(stmt, 8, it->parent_url.c_str(), -1, SQLITE_STATIC);
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                QueueItem q;
                q.id = sqlite3_column_int64(stmt, 0);
                q.url = it->url;
                q.host = it->host;
                q.is_onion = it->is_onion;
                q.stage = it->stage;
                q.depth = it->depth;
                q.priority = it->priority;
                q.discovery_source = it->discovery_source;
                q.parent_url = it->parent_url;
                q.state = "queued";
                new_items.push_back(std::move(q));
                inserted++;
            }
        }
        sqlite3_finalize(stmt);
    }
    exec_sql("COMMIT;");

    if (!new_items.empty()) {
        std::lock_guard<std::mutex> mlk(mem_mu_);
        for (auto& q : new_items) {
            host_queues_[q.host].push_back(std::move(q));
        }
    }
    return inserted;
}

std::optional<QueueItem> Storage::pop_next_queued() {
    return pop_next_queued_excluding({});
}

std::optional<QueueItem> Storage::pop_next_queued_for_host(const std::string& host) {
    std::optional<QueueItem> item;
    {
        std::lock_guard<std::mutex> mlk(mem_mu_);
        auto it = host_queues_.find(host);
        if (it == host_queues_.end() || it->second.empty()) {
            if (it != host_queues_.end()) host_queues_.erase(it);
            return std::nullopt;
        }
        item = std::move(it->second.front());
        it->second.pop_front();
        if (it->second.empty()) host_queues_.erase(it);
    }

    item->state = "in_progress";
    item->attempts += 1;

    std::lock_guard<std::mutex> lock(mu_);
    const char* upd = "UPDATE crawl_queue SET state='in_progress', attempts=attempts+1, updated_at=datetime('now') WHERE id=?;";
    sqlite3_stmt* ustmt = nullptr;
    if (sqlite3_prepare_v2(db_, upd, -1, &ustmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(ustmt, 1, item->id);
        sqlite3_step(ustmt);
        sqlite3_finalize(ustmt);
    }
    return item;
}

std::optional<QueueItem> Storage::pop_next_queued_excluding(const std::unordered_set<std::string>& busy_hosts) {
    std::optional<QueueItem> item;
    {
        std::lock_guard<std::mutex> mlk(mem_mu_);
        std::string best_host;
        int best_prio = -1000000;
        int64_t best_id = 0;

        for (auto it = host_queues_.begin(); it != host_queues_.end();) {
            if (it->second.empty()) {
                it = host_queues_.erase(it);
                continue;
            }
            if (busy_hosts.find(it->first) == busy_hosts.end()) {
                const auto& front = it->second.front();
                if (best_host.empty() || front.priority > best_prio ||
                    (front.priority == best_prio && front.id < best_id)) {
                    best_host = it->first;
                    best_prio = front.priority;
                    best_id = front.id;
                }
            }
            ++it;
        }
        if (best_host.empty()) return std::nullopt;
        auto& dq = host_queues_[best_host];
        item = std::move(dq.front());
        dq.pop_front();
        if (dq.empty()) host_queues_.erase(best_host);
    }

    item->state = "in_progress";
    item->attempts += 1;

    std::lock_guard<std::mutex> lock(mu_);
    const char* upd = "UPDATE crawl_queue SET state='in_progress', attempts=attempts+1, updated_at=datetime('now') WHERE id=?;";
    sqlite3_stmt* ustmt = nullptr;
    if (sqlite3_prepare_v2(db_, upd, -1, &ustmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(ustmt, 1, item->id);
        sqlite3_step(ustmt);
        sqlite3_finalize(ustmt);
    }
    return item;
}

void Storage::mark_queue_done(int64_t queue_id) {
    std::lock_guard<std::mutex> lock(mu_);
    const char* sql = "UPDATE crawl_queue SET state='done', updated_at=datetime('now') WHERE id=?;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, queue_id);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
}

void Storage::mark_queue_failed(int64_t queue_id, bool requeue) {
    std::lock_guard<std::mutex> lock(mu_);
    const char* sql = requeue
        ? "UPDATE crawl_queue SET state='queued', priority=MAX(1, priority-10), updated_at=datetime('now') WHERE id=?;"
        : "UPDATE crawl_queue SET state='failed', updated_at=datetime('now') WHERE id=?;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, queue_id);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
    if (requeue) {
        const char* sel = "SELECT id, url, host, is_onion, stage, depth, priority, discovery_source, parent_url, state, attempts FROM crawl_queue WHERE id=? LIMIT 1;";
        sqlite3_stmt* sstmt = nullptr;
        if (sqlite3_prepare_v2(db_, sel, -1, &sstmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(sstmt, 1, queue_id);
            if (sqlite3_step(sstmt) == SQLITE_ROW) {
                QueueItem q;
                q.id = sqlite3_column_int64(sstmt, 0);
                q.url = col_text(sstmt, 1);
                q.host = col_text(sstmt, 2);
                q.is_onion = sqlite3_column_int(sstmt, 3) != 0;
                q.stage = col_text(sstmt, 4);
                q.depth = sqlite3_column_int(sstmt, 5);
                q.priority = sqlite3_column_int(sstmt, 6);
                q.discovery_source = col_text(sstmt, 7);
                q.parent_url = col_text(sstmt, 8);
                q.state = "queued";
                q.attempts = sqlite3_column_int(sstmt, 10);
                std::lock_guard<std::mutex> mlk(mem_mu_);
                host_queues_[q.host].push_back(std::move(q));
            }
            sqlite3_finalize(sstmt);
        }
    }
}

void Storage::reset_stuck_in_progress() {
    std::lock_guard<std::mutex> lock(mu_);
    exec_sql("UPDATE crawl_queue SET state='queued' WHERE state='in_progress';");
    preload_caches_locked();
}

size_t Storage::queue_size() {
    std::lock_guard<std::mutex> mlk(mem_mu_);
    size_t total = 0;
    for (const auto& [h, dq] : host_queues_) {
        total += dq.size();
    }
    return total;
}

int Storage::get_host_crawled_count(const std::string& host) {
    std::lock_guard<std::mutex> mlk(mem_mu_);
    auto it = host_crawled_counts_.find(host);
    return (it == host_crawled_counts_.end()) ? 0 : it->second;
}

void Storage::drop_queued_for_host(const std::string& host) {
    {
        std::lock_guard<std::mutex> mlk(mem_mu_);
        host_queues_.erase(host);
    }
    std::lock_guard<std::mutex> lock(mu_);
    const char* sql = "UPDATE crawl_queue SET state='done', updated_at=datetime('now') WHERE host=? AND state='queued';";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, host.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
}

int64_t Storage::upsert_site(const SiteRecord& site) {
    std::lock_guard<std::mutex> lock(mu_);
    const char* sql = R"SQL(
        INSERT INTO sites (
            url, host, is_onion, status, http_code, latency_ms, title,
            meta_description, server_header, onion_location, content_type,
            content_hash, depth, discovery_source, parent_url, artifacts_json,
            last_checked, fail_count
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), ?)
        ON CONFLICT(url) DO UPDATE SET
            status=excluded.status,
            http_code=excluded.http_code,
            latency_ms=excluded.latency_ms,
            title=CASE WHEN excluded.title != '' THEN excluded.title ELSE sites.title END,
            meta_description=CASE WHEN excluded.meta_description != '' THEN excluded.meta_description ELSE sites.meta_description END,
            server_header=CASE WHEN excluded.server_header != '' THEN excluded.server_header ELSE sites.server_header END,
            onion_location=CASE WHEN excluded.onion_location != '' THEN excluded.onion_location ELSE sites.onion_location END,
            content_type=CASE WHEN excluded.content_type != '' THEN excluded.content_type ELSE sites.content_type END,
            content_hash=CASE WHEN excluded.content_hash != '' THEN excluded.content_hash ELSE sites.content_hash END,
            artifacts_json=CASE WHEN excluded.artifacts_json != '{}' THEN excluded.artifacts_json ELSE sites.artifacts_json END,
            last_checked=datetime('now'),
            fail_count=CASE WHEN excluded.status='online' THEN 0 ELSE sites.fail_count + 1 END
        RETURNING id;
    )SQL";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        throw std::runtime_error(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(stmt, 1, site.url.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, site.host.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 3, site.is_onion ? 1 : 0);
    sqlite3_bind_text(stmt, 4, site.status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 5, site.http_code);
    sqlite3_bind_int(stmt, 6, site.latency_ms);
    sqlite3_bind_text(stmt, 7, site.title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, site.meta_description.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, site.server_header.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 10, site.onion_location.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 11, site.content_type.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 12, site.content_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 13, site.depth);
    sqlite3_bind_text(stmt, 14, site.discovery_source.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 15, site.parent_url.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 16, site.artifacts_json.empty() ? "{}" : site.artifacts_json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 17, site.status == "online" ? 0 : 1);

    int64_t id = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        id = sqlite3_column_int64(stmt, 0);
    }
    sqlite3_finalize(stmt);

    // Refresh per-host crawled page count in RAM
    const char* csql = "SELECT COUNT(*) FROM sites WHERE host = ?;";
    sqlite3_stmt* cstmt = nullptr;
    if (sqlite3_prepare_v2(db_, csql, -1, &cstmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(cstmt, 1, site.host.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(cstmt) == SQLITE_ROW) {
            int cnt = sqlite3_column_int(cstmt, 0);
            std::lock_guard<std::mutex> mlk(mem_mu_);
            host_crawled_counts_[site.host] = cnt;
        }
        sqlite3_finalize(cstmt);
    }
    return id;
}

void Storage::record_site_check(int64_t site_id, const std::string& status, int http_code,
                                int latency_ms, const std::string& error_msg) {
    std::lock_guard<std::mutex> lock(mu_);
    const char* sql = "INSERT INTO site_checks (site_id, status, http_code, latency_ms, error_msg) VALUES (?, ?, ?, ?, ?);";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, site_id);
        sqlite3_bind_text(stmt, 2, status.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 3, http_code);
        sqlite3_bind_int(stmt, 4, latency_ms);
        sqlite3_bind_text(stmt, 5, error_msg.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
}

std::optional<SiteRecord> Storage::get_site_by_url(const std::string& url) {
    std::lock_guard<std::mutex> lock(mu_);
    const char* sql = R"SQL(
        SELECT id, url, host, is_onion, status, http_code, latency_ms, title,
               meta_description, server_header, onion_location, content_type,
               content_hash, depth, discovery_source, parent_url, artifacts_json,
               first_seen, last_checked, fail_count
        FROM sites WHERE url = ? LIMIT 1;
    )SQL";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return std::nullopt;
    sqlite3_bind_text(stmt, 1, url.c_str(), -1, SQLITE_TRANSIENT);
    std::optional<SiteRecord> out;
    if (sqlite3_step(stmt) == SQLITE_ROW) out = read_site_row(stmt);
    sqlite3_finalize(stmt);
    return out;
}

std::optional<SiteRecord> Storage::get_site_by_id(int64_t id) {
    std::lock_guard<std::mutex> lock(mu_);
    const char* sql = R"SQL(
        SELECT id, url, host, is_onion, status, http_code, latency_ms, title,
               meta_description, server_header, onion_location, content_type,
               content_hash, depth, discovery_source, parent_url, artifacts_json,
               first_seen, last_checked, fail_count
        FROM sites WHERE id = ? LIMIT 1;
    )SQL";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return std::nullopt;
    sqlite3_bind_int64(stmt, 1, id);
    std::optional<SiteRecord> out;
    if (sqlite3_step(stmt) == SQLITE_ROW) out = read_site_row(stmt);
    sqlite3_finalize(stmt);
    return out;
}

std::vector<SiteRecord> Storage::list_sites(const std::string& status_filter,
                                            bool onion_only,
                                            int limit,
                                            int offset) {
    std::lock_guard<std::mutex> lock(read_mu_);
    sqlite3* rdb = read_db_ ? read_db_ : db_;
    std::string sql = R"SQL(
        SELECT id, url, host, is_onion, status, http_code, latency_ms, title,
               meta_description, server_header, onion_location, content_type,
               content_hash, depth, discovery_source, parent_url, artifacts_json,
               first_seen, last_checked, fail_count
        FROM sites WHERE 1=1
    )SQL";
    if (!status_filter.empty() && status_filter != "all") {
        sql += " AND status = ? ";
    }
    if (onion_only) {
        sql += " AND is_onion = 1 ";
    }
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?;";

    sqlite3_stmt* stmt = nullptr;
    std::vector<SiteRecord> out;
    if (sqlite3_prepare_v2(rdb, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return out;
    int idx = 1;
    if (!status_filter.empty() && status_filter != "all") {
        sqlite3_bind_text(stmt, idx++, status_filter.c_str(), -1, SQLITE_TRANSIENT);
    }
    sqlite3_bind_int(stmt, idx++, limit);
    sqlite3_bind_int(stmt, idx++, offset);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        out.push_back(read_site_row(stmt));
    }
    sqlite3_finalize(stmt);
    return out;
}

std::vector<SiteRecord> Storage::list_unique_sites(const std::string& status_filter,
                                                   bool onion_only,
                                                   int limit,
                                                   int offset) {
    std::lock_guard<std::mutex> lock(read_mu_);
    sqlite3* rdb = read_db_ ? read_db_ : db_;
    std::string where_clause = " WHERE 1=1 ";
    if (!status_filter.empty() && status_filter != "all") {
        where_clause += " AND status = ? ";
    }
    if (onion_only) {
        where_clause += " AND is_onion = 1 ";
    }

    std::string sql = R"SQL(
        WITH ranked AS (
            SELECT id, url, host, is_onion, status, http_code, latency_ms, title,
                   meta_description, server_header, onion_location, content_type,
                   content_hash, depth, discovery_source, parent_url, artifacts_json,
                   first_seen, last_checked, fail_count,
                   COUNT(*) OVER (PARTITION BY host) AS page_count,
                   ROW_NUMBER() OVER (
                       PARTITION BY host
                       ORDER BY (status = 'online') DESC, length(url) ASC, id ASC
                   ) AS rn
            FROM sites
        )SQL" + where_clause + R"SQL(
        )
        SELECT id, url, host, is_onion, status, http_code, latency_ms, title,
               meta_description, server_header, onion_location, content_type,
               content_hash, depth, discovery_source, parent_url, artifacts_json,
               first_seen, last_checked, fail_count, page_count
        FROM ranked
        WHERE rn = 1
        ORDER BY id DESC
        LIMIT ? OFFSET ?;
    )SQL";

    sqlite3_stmt* stmt = nullptr;
    std::vector<SiteRecord> out;
    if (sqlite3_prepare_v2(rdb, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return out;
    int idx = 1;
    if (!status_filter.empty() && status_filter != "all") {
        sqlite3_bind_text(stmt, idx++, status_filter.c_str(), -1, SQLITE_TRANSIENT);
    }
    sqlite3_bind_int(stmt, idx++, limit);
    sqlite3_bind_int(stmt, idx++, offset);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        SiteRecord s = read_site_row(stmt);
        s.page_count = sqlite3_column_int(stmt, 20);
        out.push_back(std::move(s));
    }
    sqlite3_finalize(stmt);
    return out;
}

std::vector<std::string> Storage::get_known_onion_hosts(int limit) {
    std::lock_guard<std::mutex> lock(mu_);
    const char* sql = "SELECT DISTINCT host FROM sites WHERE is_onion = 1 LIMIT ?;";
    sqlite3_stmt* stmt = nullptr;
    std::vector<std::string> out;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
    sqlite3_bind_int(stmt, 1, limit);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        out.push_back(col_text(stmt, 0));
    }
    sqlite3_finalize(stmt);
    return out;
}

int64_t Storage::ensure_site_stub_locked(const std::string& site_url) {
    const char* sel = "SELECT id FROM sites WHERE url = ? LIMIT 1;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sel, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, site_url.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            int64_t id = sqlite3_column_int64(stmt, 0);
            sqlite3_finalize(stmt);
            return id;
        }
        sqlite3_finalize(stmt);
    }

    auto parsed = parse_and_canonicalize_url(site_url);
    std::string host = parsed.valid ? parsed.host : site_url;
    bool is_onion = parsed.valid ? parsed.is_onion : false;

    const char* ins = "INSERT INTO sites (url, host, is_onion, status) VALUES (?, ?, ?, 'pending') RETURNING id;";
    sqlite3_stmt* istmt = nullptr;
    int64_t id = 0;
    if (sqlite3_prepare_v2(db_, ins, -1, &istmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(istmt, 1, site_url.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(istmt, 2, host.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(istmt, 3, is_onion ? 1 : 0);
        if (sqlite3_step(istmt) == SQLITE_ROW) {
            id = sqlite3_column_int64(istmt, 0);
        }
        sqlite3_finalize(istmt);
    }
    return id;
}

Bytecode Storage::register_keyword_locked(int64_t site_id,
                                          const std::string& site_url,
                                          const std::string& normalized_word) {
    if (normalized_word.empty()) return {};

    Bytecode code;
    bool is_new = false;
    uint64_t new_id = 0;
    {
        std::lock_guard<std::mutex> mlk(mem_mu_);
        auto it = kw_cache_.find(normalized_word);
        if (it != kw_cache_.end()) {
            code = it->second;
        } else {
            new_id = next_kw_id_++;
            code = encode_bytecode(new_id);
            kw_cache_.emplace(normalized_word, code);
            is_new = true;
        }
    }

    if (is_new) {
        const char* ins = "INSERT OR IGNORE INTO keyword_entries (id, code, word) VALUES (?, ?, ?);";
        sqlite3_stmt* istmt = nullptr;
        if (sqlite3_prepare_v2(db_, ins, -1, &istmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(istmt, 1, static_cast<int64_t>(new_id));
            sqlite3_bind_blob(istmt, 2, code.data(), static_cast<int>(code.size()), SQLITE_STATIC);
            sqlite3_bind_text(istmt, 3, normalized_word.c_str(), -1, SQLITE_STATIC);
            sqlite3_step(istmt);
            sqlite3_finalize(istmt);
        }
    }

    if (code.empty()) return {};

    // 3. Store site_url as child of that bytecode (PRIMARY KEY (code, site_id) prevents duplicates)
    const char* ins_child = "INSERT OR IGNORE INTO keyword_children (code, site_id, site_url) VALUES (?, ?, ?);";
    sqlite3_stmt* cstmt = nullptr;
    if (sqlite3_prepare_v2(db_, ins_child, -1, &cstmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_blob(cstmt, 1, code.data(), static_cast<int>(code.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(cstmt, 2, site_id);
        sqlite3_bind_text(cstmt, 3, site_url.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(cstmt);
        sqlite3_finalize(cstmt);
    }

    // 4. Store ONLY the binary bytecode on the site (never raw keywords)
    const char* ins_sc = "INSERT OR IGNORE INTO site_keyword_codes (site_id, code) VALUES (?, ?);";
    sqlite3_stmt* sstmt = nullptr;
    if (sqlite3_prepare_v2(db_, ins_sc, -1, &sstmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(sstmt, 1, site_id);
        sqlite3_bind_blob(sstmt, 2, code.data(), static_cast<int>(code.size()), SQLITE_TRANSIENT);
        sqlite3_step(sstmt);
        sqlite3_finalize(sstmt);
    }

    return code;
}

Bytecode Storage::register_keyword(const std::string& site_url, const std::string& keyword) {
    std::string word = normalize_word(keyword);
    if (word.empty()) return {};

    std::lock_guard<std::mutex> lock(mu_);
    exec_sql("BEGIN IMMEDIATE;");
    try {
        int64_t site_id = ensure_site_stub_locked(site_url);
        Bytecode code = register_keyword_locked(site_id, site_url, word);
        exec_sql("COMMIT;");
        return code;
    } catch (...) {
        exec_sql("ROLLBACK;");
        throw;
    }
}

std::vector<Bytecode> Storage::register_keywords_batch(const std::string& site_url,
                                                       const std::vector<std::string>& keywords) {
    std::vector<Bytecode> codes;
    codes.reserve(keywords.size());
    if (keywords.empty()) return codes;

    // Step 1: Resolve all words in O(1) RAM using kw_cache_, allocating new bytecodes only for brand-new words
    struct NewKw {
        uint64_t id;
        Bytecode code;
        std::string word;
    };
    std::vector<NewKw> new_words;
    std::vector<std::string> norm_words;
    norm_words.reserve(keywords.size());
    for (const auto& kw : keywords) {
        std::string w = normalize_word(kw);
        if (!w.empty()) norm_words.push_back(std::move(w));
    }

    {
        std::lock_guard<std::mutex> mlk(mem_mu_);
        for (const auto& w : norm_words) {
            auto it = kw_cache_.find(w);
            if (it != kw_cache_.end()) {
                codes.push_back(it->second);
            } else {
                uint64_t id = next_kw_id_++;
                Bytecode c = encode_bytecode(id);
                kw_cache_.emplace(w, c);
                new_words.push_back({id, c, w});
                codes.push_back(std::move(c));
            }
        }
    }

    // Step 2: Single fast batched SQLite write (ZERO SELECT or UPDATE queries!)
    std::lock_guard<std::mutex> lock(mu_);
    exec_sql("BEGIN IMMEDIATE;");
    sqlite3_stmt* ins_stmt = nullptr;
    sqlite3_stmt* child_stmt = nullptr;
    sqlite3_stmt* sc_stmt = nullptr;
    try {
        int64_t site_id = ensure_site_stub_locked(site_url);

        if (!new_words.empty()) {
            sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO keyword_entries (id, code, word) VALUES (?, ?, ?);", -1, &ins_stmt, nullptr);
            if (ins_stmt) {
                for (const auto& nw : new_words) {
                    sqlite3_reset(ins_stmt);
                    sqlite3_clear_bindings(ins_stmt);
                    sqlite3_bind_int64(ins_stmt, 1, static_cast<int64_t>(nw.id));
                    sqlite3_bind_blob(ins_stmt, 2, nw.code.data(), static_cast<int>(nw.code.size()), SQLITE_STATIC);
                    sqlite3_bind_text(ins_stmt, 3, nw.word.c_str(), -1, SQLITE_STATIC);
                    sqlite3_step(ins_stmt);
                }
                sqlite3_finalize(ins_stmt);
                ins_stmt = nullptr;
            }
        }

        sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO keyword_children (code, site_id, site_url) VALUES (?, ?, ?);", -1, &child_stmt, nullptr);
        sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO site_keyword_codes (site_id, code) VALUES (?, ?);", -1, &sc_stmt, nullptr);

        for (const auto& code : codes) {
            if (child_stmt) {
                sqlite3_reset(child_stmt);
                sqlite3_clear_bindings(child_stmt);
                sqlite3_bind_blob(child_stmt, 1, code.data(), static_cast<int>(code.size()), SQLITE_STATIC);
                sqlite3_bind_int64(child_stmt, 2, site_id);
                sqlite3_bind_text(child_stmt, 3, site_url.c_str(), -1, SQLITE_STATIC);
                sqlite3_step(child_stmt);
            }
            if (sc_stmt) {
                sqlite3_reset(sc_stmt);
                sqlite3_clear_bindings(sc_stmt);
                sqlite3_bind_int64(sc_stmt, 1, site_id);
                sqlite3_bind_blob(sc_stmt, 2, code.data(), static_cast<int>(code.size()), SQLITE_STATIC);
                sqlite3_step(sc_stmt);
            }
        }

        if (child_stmt) sqlite3_finalize(child_stmt);
        if (sc_stmt) sqlite3_finalize(sc_stmt);
        exec_sql("COMMIT;");
    } catch (...) {
        if (ins_stmt) sqlite3_finalize(ins_stmt);
        if (child_stmt) sqlite3_finalize(child_stmt);
        if (sc_stmt) sqlite3_finalize(sc_stmt);
        exec_sql("ROLLBACK;");
        throw;
    }
    return codes;
}

std::vector<Bytecode> Storage::get_site_codes(int64_t site_id, int limit) {
    std::lock_guard<std::mutex> lock(read_mu_);
    sqlite3* rdb = read_db_ ? read_db_ : db_;
    const char* sql = "SELECT code FROM site_keyword_codes WHERE site_id = ? ORDER BY length(code) ASC, code ASC LIMIT ?;";
    sqlite3_stmt* stmt = nullptr;
    std::vector<Bytecode> out;
    if (sqlite3_prepare_v2(rdb, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
    sqlite3_bind_int64(stmt, 1, site_id);
    sqlite3_bind_int(stmt, 2, limit);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        out.push_back(col_blob(stmt, 0));
    }
    sqlite3_finalize(stmt);
    return out;
}

std::vector<Bytecode> Storage::get_host_codes(const std::string& host, int limit) {
    std::lock_guard<std::mutex> lock(read_mu_);
    sqlite3* rdb = read_db_ ? read_db_ : db_;
    const char* sql = R"SQL(
        SELECT DISTINCT skc.code
        FROM site_keyword_codes skc
        JOIN sites s ON s.id = skc.site_id
        WHERE s.host = ?
        ORDER BY length(skc.code) ASC, skc.code ASC
        LIMIT ?;
    )SQL";
    sqlite3_stmt* stmt = nullptr;
    std::vector<Bytecode> out;
    if (sqlite3_prepare_v2(rdb, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
    sqlite3_bind_text(stmt, 1, host.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, limit);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        out.push_back(col_blob(stmt, 0));
    }
    sqlite3_finalize(stmt);
    return out;
}

std::optional<KeywordEntry> Storage::lookup_word(const std::string& word) {
    std::string norm = normalize_word(word);
    if (norm.empty()) return std::nullopt;
    std::lock_guard<std::mutex> lock(read_mu_);
    sqlite3* rdb = read_db_ ? read_db_ : db_;
    const char* sql = R"SQL(
        SELECT ke.code, ke.word, COUNT(kc.site_id)
        FROM keyword_entries ke
        LEFT JOIN keyword_children kc ON kc.code = ke.code
        WHERE ke.word = ?
        GROUP BY ke.code, ke.word
        LIMIT 1;
    )SQL";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(rdb, sql, -1, &stmt, nullptr) != SQLITE_OK) return std::nullopt;
    sqlite3_bind_text(stmt, 1, norm.c_str(), -1, SQLITE_TRANSIENT);
    std::optional<KeywordEntry> res;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        KeywordEntry e;
        e.code = col_blob(stmt, 0);
        e.word = col_text(stmt, 1);
        e.site_count = sqlite3_column_int64(stmt, 2);
        res = e;
    }
    sqlite3_finalize(stmt);
    return res;
}

std::vector<SiteRecord> Storage::search_keywords(const std::vector<std::string>& words,
                                                 bool match_all,
                                                 int limit) {
    std::vector<std::string> norm_words;
    for (const auto& w : words) {
        auto nw = normalize_word(w);
        if (!nw.empty() && std::find(norm_words.begin(), norm_words.end(), nw) == norm_words.end()) {
            norm_words.push_back(std::move(nw));
        }
    }
    std::vector<SiteRecord> out;
    if (norm_words.empty()) return out;

    std::lock_guard<std::mutex> lock(read_mu_);
    sqlite3* rdb = read_db_ ? read_db_ : db_;
    std::string placeholders;
    for (size_t i = 0; i < norm_words.size(); ++i) {
        if (i > 0) placeholders += ",";
        placeholders += "?";
    }

    std::string having_clause = match_all ? " HAVING COUNT(DISTINCT ke.code) = ? " : "";

    std::string sql = R"SQL(
        WITH matched_pages AS (
            SELECT s.*, COUNT(DISTINCT ke.code) AS match_score
            FROM sites s
            JOIN keyword_children kc ON kc.site_id = s.id
            JOIN keyword_entries ke ON ke.code = kc.code
            WHERE ke.word IN ()SQL" + placeholders + R"SQL()
            GROUP BY s.id
            )SQL" + having_clause + R"SQL(
        ),
        ranked AS (
            SELECT id, url, host, is_onion, status, http_code, latency_ms, title,
                   meta_description, server_header, onion_location, content_type,
                   content_hash, depth, discovery_source, parent_url, artifacts_json,
                   first_seen, last_checked, fail_count, match_score,
                   COUNT(*) OVER (PARTITION BY host) AS page_count,
                   ROW_NUMBER() OVER (
                       PARTITION BY host
                       ORDER BY (status = 'online') DESC, match_score DESC, length(url) ASC, id ASC
                   ) AS rn
            FROM matched_pages
        )
        SELECT id, url, host, is_onion, status, http_code, latency_ms, title,
               meta_description, server_header, onion_location, content_type,
               content_hash, depth, discovery_source, parent_url, artifacts_json,
               first_seen, last_checked, fail_count, page_count
        FROM ranked
        WHERE rn = 1
        ORDER BY (status = 'online') DESC, match_score DESC, id DESC
        LIMIT ?;
    )SQL";

    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(rdb, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return out;
    int idx = 1;
    for (const auto& w : norm_words) {
        sqlite3_bind_text(stmt, idx++, w.c_str(), -1, SQLITE_TRANSIENT);
    }
    if (match_all) {
        sqlite3_bind_int(stmt, idx++, static_cast<int>(norm_words.size()));
    }
    sqlite3_bind_int(stmt, idx++, limit);

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        SiteRecord s = read_site_row(stmt);
        s.page_count = sqlite3_column_int(stmt, 20);
        out.push_back(std::move(s));
    }
    sqlite3_finalize(stmt);
    return out;
}

std::vector<KeywordEntry> Storage::list_top_keywords(int limit) {
    std::lock_guard<std::mutex> lock(read_mu_);
    sqlite3* rdb = read_db_ ? read_db_ : db_;
    const char* sql = R"SQL(
        SELECT ke.code, ke.word, COUNT(kc.site_id) AS cnt
        FROM keyword_entries ke
        LEFT JOIN keyword_children kc ON kc.code = ke.code
        GROUP BY ke.code, ke.word
        ORDER BY cnt DESC, ke.id ASC
        LIMIT ?;
    )SQL";
    sqlite3_stmt* stmt = nullptr;
    std::vector<KeywordEntry> out;
    if (sqlite3_prepare_v2(rdb, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
    sqlite3_bind_int(stmt, 1, limit);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        KeywordEntry e;
        e.code = col_blob(stmt, 0);
        e.word = col_text(stmt, 1);
        e.site_count = sqlite3_column_int64(stmt, 2);
        out.push_back(std::move(e));
    }
    sqlite3_finalize(stmt);
    return out;
}

Stats Storage::get_stats() {
    std::lock_guard<std::mutex> lock(read_mu_);
    sqlite3* rdb = read_db_ ? read_db_ : db_;
    Stats st;
    auto query_int = [rdb](const char* sql) -> int64_t {
        sqlite3_stmt* stmt = nullptr;
        int64_t val = 0;
        if (sqlite3_prepare_v2(rdb, sql, -1, &stmt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(stmt) == SQLITE_ROW) val = sqlite3_column_int64(stmt, 0);
            sqlite3_finalize(stmt);
        }
        return val;
    };
    st.total_sites = query_int("SELECT COUNT(*) FROM sites;");
    st.online_sites = query_int("SELECT COUNT(*) FROM sites WHERE status='online';");
    st.down_sites = query_int("SELECT COUNT(*) FROM sites WHERE status IN ('down','timeout','error');");
    st.onion_sites = query_int("SELECT COUNT(*) FROM sites WHERE is_onion=1;");
    st.queue_pending = query_int("SELECT COUNT(*) FROM crawl_queue WHERE state='queued';");
    st.queue_done = query_int("SELECT COUNT(*) FROM crawl_queue WHERE state='done';");
    st.total_keywords = query_int("SELECT COUNT(*) FROM keyword_entries;");
    st.total_keyword_links = query_int("SELECT COUNT(*) FROM keyword_children;");
    return st;
}

bool Storage::export_json(const std::string& out_path) {
    auto sites = list_sites("all", false, 1000000, 0);
    std::ofstream ofs(out_path);
    if (!ofs) return false;

    auto get_site_words = [this](int64_t site_id) -> std::vector<std::string> {
        std::lock_guard<std::mutex> lock(mu_);
        const char* sql = R"SQL(
            SELECT ke.word
            FROM site_keyword_codes skc
            JOIN keyword_entries ke ON ke.code = skc.code
            WHERE skc.site_id = ?
            ORDER BY ke.id ASC;
        )SQL";
        sqlite3_stmt* stmt = nullptr;
        std::vector<std::string> words;
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(stmt, 1, site_id);
            while (sqlite3_step(stmt) == SQLITE_ROW) {
                words.push_back(col_text(stmt, 0));
            }
            sqlite3_finalize(stmt);
        }
        return words;
    };

    std::vector<QueueItem> queued_items;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const char* qsql = R"SQL(
            SELECT id, url, host, is_onion, stage, depth, priority, discovery_source, parent_url, state, attempts
            FROM crawl_queue WHERE state = 'queued' ORDER BY id ASC LIMIT 1000000;
        )SQL";
        sqlite3_stmt* qstmt = nullptr;
        if (sqlite3_prepare_v2(db_, qsql, -1, &qstmt, nullptr) == SQLITE_OK) {
            while (sqlite3_step(qstmt) == SQLITE_ROW) {
                QueueItem q;
                q.url = col_text(qstmt, 1);
                q.host = col_text(qstmt, 2);
                q.is_onion = sqlite3_column_int(qstmt, 3) != 0;
                q.stage = col_text(qstmt, 4);
                q.depth = sqlite3_column_int(qstmt, 5);
                q.priority = sqlite3_column_int(qstmt, 6);
                q.discovery_source = col_text(qstmt, 7);
                q.parent_url = col_text(qstmt, 8);
                queued_items.push_back(std::move(q));
            }
            sqlite3_finalize(qstmt);
        }
    }

    ofs << "{\n  \"format\": \"soulfinder-bundle-v1\",\n  \"sites\": [\n";
    for (size_t i = 0; i < sites.size(); ++i) {
        const auto& s = sites[i];
        auto codes = get_site_codes(s.id, 50000);
        auto words = get_site_words(s.id);
        ofs << "    {\n"
            << "      \"url\": \"" << json_escape(s.url) << "\",\n"
            << "      \"host\": \"" << json_escape(s.host) << "\",\n"
            << "      \"is_onion\": " << (s.is_onion ? "true" : "false") << ",\n"
            << "      \"status\": \"" << json_escape(s.status) << "\",\n"
            << "      \"http_code\": " << s.http_code << ",\n"
            << "      \"latency_ms\": " << s.latency_ms << ",\n"
            << "      \"title\": \"" << json_escape(s.title) << "\",\n"
            << "      \"meta_description\": \"" << json_escape(s.meta_description) << "\",\n"
            << "      \"server_header\": \"" << json_escape(s.server_header) << "\",\n"
            << "      \"onion_location\": \"" << json_escape(s.onion_location) << "\",\n"
            << "      \"content_type\": \"" << json_escape(s.content_type) << "\",\n"
            << "      \"content_hash\": \"" << json_escape(s.content_hash) << "\",\n"
            << "      \"depth\": " << s.depth << ",\n"
            << "      \"discovery_source\": \"" << json_escape(s.discovery_source) << "\",\n"
            << "      \"parent_url\": \"" << json_escape(s.parent_url) << "\",\n"
            << "      \"artifacts_json\": \"" << json_escape(s.artifacts_json) << "\",\n"
            << "      \"keyword_codes\": [";
        for (size_t j = 0; j < codes.size(); ++j) {
            if (j > 0) ofs << ", ";
            ofs << "\"" << bytecode_to_hex(codes[j]) << "\"";
        }
        ofs << "],\n      \"words\": [";
        for (size_t j = 0; j < words.size(); ++j) {
            if (j > 0) ofs << ", ";
            ofs << "\"" << json_escape(words[j]) << "\"";
        }
        ofs << "]\n    }" << (i + 1 < sites.size() ? "," : "") << "\n";
    }
    ofs << "  ],\n  \"queue\": [\n";
    for (size_t i = 0; i < queued_items.size(); ++i) {
        const auto& q = queued_items[i];
        ofs << "    {\n"
            << "      \"url\": \"" << json_escape(q.url) << "\",\n"
            << "      \"host\": \"" << json_escape(q.host) << "\",\n"
            << "      \"is_onion\": " << (q.is_onion ? "true" : "false") << ",\n"
            << "      \"stage\": \"" << json_escape(q.stage) << "\",\n"
            << "      \"depth\": " << q.depth << ",\n"
            << "      \"priority\": " << q.priority << ",\n"
            << "      \"discovery_source\": \"" << json_escape(q.discovery_source) << "\",\n"
            << "      \"parent_url\": \"" << json_escape(q.parent_url) << "\"\n"
            << "    }" << (i + 1 < queued_items.size() ? "," : "") << "\n";
    }
    ofs << "  ]\n}\n";
    ::chmod(out_path.c_str(), 0600);
    return true;
}

namespace {

struct JsonVal {
    enum Type { JNull, JBool, JInt, JStr, JArr, JObj };
    Type type = JNull;
    bool bval = false;
    int64_t ival = 0;
    std::string sval;
    std::vector<JsonVal> arr;
    std::vector<std::pair<std::string, JsonVal>> obj;

    const JsonVal* get(const std::string& key) const {
        if (type != JObj) return nullptr;
        for (const auto& [k, v] : obj) {
            if (k == key) return &v;
        }
        return nullptr;
    }
    std::string str(const std::string& key, const std::string& def = "") const {
        const auto* v = get(key);
        return (v && v->type == JStr) ? v->sval : def;
    }
    int64_t num(const std::string& key, int64_t def = 0) const {
        const auto* v = get(key);
        return (v && v->type == JInt) ? v->ival : def;
    }
    bool boolean(const std::string& key, bool def = false) const {
        const auto* v = get(key);
        return (v && v->type == JBool) ? v->bval : def;
    }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& s) : s_(s) {}
    bool parse(JsonVal& out) {
        skip_ws();
        if (!parse_val(out)) return false;
        skip_ws();
        return pos_ == s_.size();
    }

private:
    const std::string& s_;
    size_t pos_ = 0;

    void skip_ws() {
        while (pos_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[pos_]))) ++pos_;
    }

    bool parse_str(std::string& out) {
        if (pos_ >= s_.size() || s_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= s_.size()) return false;
                char esc = s_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (pos_ + 4 > s_.size()) return false;
                        unsigned int cp = 0;
                        for (int i = 0; i < 4; ++i) {
                            char h = s_[pos_++];
                            cp <<= 4;
                            if (h >= '0' && h <= '9') cp |= (h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= (h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') cp |= (h - 'A' + 10);
                            else return false;
                        }
                        if (cp < 0x80) out.push_back(static_cast<char>(cp));
                        else out.push_back('?');
                        break;
                    }
                    default: return false;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool parse_val(JsonVal& out) {
        skip_ws();
        if (pos_ >= s_.size()) return false;
        char c = s_[pos_];
        if (c == '"') {
            out.type = JsonVal::JStr;
            return parse_str(out.sval);
        }
        if (c == '{') {
            out.type = JsonVal::JObj;
            ++pos_;
            skip_ws();
            if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return true; }
            while (pos_ < s_.size()) {
                skip_ws();
                std::string key;
                if (!parse_str(key)) return false;
                skip_ws();
                if (pos_ >= s_.size() || s_[pos_] != ':') return false;
                ++pos_;
                JsonVal val;
                if (!parse_val(val)) return false;
                out.obj.emplace_back(std::move(key), std::move(val));
                skip_ws();
                if (pos_ < s_.size() && s_[pos_] == ',') { ++pos_; continue; }
                if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return true; }
                return false;
            }
            return false;
        }
        if (c == '[') {
            out.type = JsonVal::JArr;
            ++pos_;
            skip_ws();
            if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return true; }
            while (pos_ < s_.size()) {
                JsonVal val;
                if (!parse_val(val)) return false;
                out.arr.push_back(std::move(val));
                skip_ws();
                if (pos_ < s_.size() && s_[pos_] == ',') { ++pos_; continue; }
                if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return true; }
                return false;
            }
            return false;
        }
        if (s_.compare(pos_, 4, "true") == 0) { pos_ += 4; out.type = JsonVal::JBool; out.bval = true; return true; }
        if (s_.compare(pos_, 5, "false") == 0) { pos_ += 5; out.type = JsonVal::JBool; out.bval = false; return true; }
        if (s_.compare(pos_, 4, "null") == 0) { pos_ += 4; out.type = JsonVal::JNull; return true; }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            size_t start = pos_;
            if (s_[pos_] == '-') ++pos_;
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) {
                while (pos_ < s_.size() && (std::isdigit(static_cast<unsigned char>(s_[pos_])) ||
                       s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E' ||
                       s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            }
            out.type = JsonVal::JInt;
            try { out.ival = std::stoll(s_.substr(start, pos_ - start)); } catch (...) { out.ival = 0; }
            return true;
        }
        return false;
    }
};

} // namespace

ImportResult Storage::import_json(const std::string& in_path) {
    ImportResult res;
    std::ifstream ifs(in_path);
    if (!ifs) {
        res.error = "Cannot open file: " + in_path;
        return res;
    }
    std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    JsonVal root;
    JsonParser parser(content);
    if (!parser.parse(root)) {
        res.error = "Invalid JSON bundle format";
        return res;
    }

    const JsonVal* sites_arr = nullptr;
    const JsonVal* queue_arr = nullptr;
    if (root.type == JsonVal::JObj) {
        sites_arr = root.get("sites");
        queue_arr = root.get("queue");
    } else if (root.type == JsonVal::JArr) {
        sites_arr = &root;
    } else {
        res.error = "Unexpected JSON root type";
        return res;
    }

    if (sites_arr && sites_arr->type == JsonVal::JArr) {
        for (const auto& item : sites_arr->arr) {
            if (item.type != JsonVal::JObj) continue;
            std::string url = item.str("url");
            if (url.empty()) continue;

            SiteRecord s;
            s.url = url;
            s.host = item.str("host");
            if (s.host.empty()) {
                auto p = parse_and_canonicalize_url(url);
                s.host = p.valid ? p.host : url;
                s.is_onion = p.valid ? p.is_onion : item.boolean("is_onion", false);
            } else {
                s.is_onion = item.boolean("is_onion", is_onion_host(s.host));
            }
            s.status = item.str("status", "pending");
            s.http_code = static_cast<int>(item.num("http_code", 0));
            s.latency_ms = static_cast<int>(item.num("latency_ms", 0));
            s.title = item.str("title");
            s.meta_description = item.str("meta_description");
            s.server_header = item.str("server_header");
            s.onion_location = item.str("onion_location");
            s.content_type = item.str("content_type");
            s.content_hash = item.str("content_hash");
            s.depth = static_cast<int>(item.num("depth", 0));
            s.discovery_source = item.str("discovery_source", "import");
            s.parent_url = item.str("parent_url");
            s.artifacts_json = item.str("artifacts_json", "{}");

            upsert_site(s);
            res.sites_imported++;

            const auto* words_val = item.get("words");
            if (words_val && words_val->type == JsonVal::JArr && !words_val->arr.empty()) {
                std::vector<std::string> words;
                words.reserve(words_val->arr.size());
                for (const auto& w : words_val->arr) {
                    if (w.type == JsonVal::JStr && !w.sval.empty()) words.push_back(w.sval);
                }
                auto codes = register_keywords_batch(s.url, words);
                res.keywords_linked += static_cast<int64_t>(codes.size());
            }
        }
    }

    if (queue_arr && queue_arr->type == JsonVal::JArr) {
        for (const auto& q : queue_arr->arr) {
            if (q.type != JsonVal::JObj) continue;
            std::string url = q.str("url");
            if (url.empty()) continue;
            auto p = parse_and_canonicalize_url(url);
            std::string host = q.str("host", p.valid ? p.host : url);
            bool is_onion = q.boolean("is_onion", p.valid ? p.is_onion : false);
            if (enqueue_url(url,
                            host,
                            is_onion,
                            q.str("stage", "seed"),
                            static_cast<int>(q.num("depth", 0)),
                            static_cast<int>(q.num("priority", 100)),
                            q.str("discovery_source", "import"),
                            q.str("parent_url"))) {
                res.queue_imported++;
            }
        }
    }

    res.ok = true;
    return res;
}

} // namespace soulfinder
