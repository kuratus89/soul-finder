#include "soulfinder/storage.hpp"
#include "soulfinder/security.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <stdexcept>
#include <sys/stat.h>

namespace soulfinder {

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

std::string format_code(int64_t id) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "SF-%06lld", static_cast<long long>(id));
    return std::string(buf);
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
}

Storage::~Storage() {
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

        -- Central Keyword -> Code Registry
        CREATE TABLE IF NOT EXISTS keyword_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE NOT NULL,
            word TEXT UNIQUE NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_kw_word ON keyword_entries(word);

        -- Stores each site_url as a child of a keyword code; PK prevents duplicate keyword/code per website
        CREATE TABLE IF NOT EXISTS keyword_children (
            code TEXT NOT NULL REFERENCES keyword_entries(code) ON DELETE CASCADE,
            site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
            site_url TEXT NOT NULL,
            PRIMARY KEY (code, site_id)
        );
        CREATE INDEX IF NOT EXISTS idx_kw_children_site ON keyword_children(site_id);

        -- Stores ONLY codes (never raw keywords) for each website
        CREATE TABLE IF NOT EXISTS site_keyword_codes (
            site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
            code TEXT NOT NULL REFERENCES keyword_entries(code) ON DELETE CASCADE,
            PRIMARY KEY (site_id, code)
        );
    )SQL");
}

bool Storage::enqueue_url(const std::string& url,
                          const std::string& host,
                          bool is_onion,
                          const std::string& stage,
                          int depth,
                          int priority,
                          const std::string& discovery_source,
                          const std::string& parent_url) {
    std::lock_guard<std::mutex> lock(mu_);
    const char* sql = R"SQL(
        INSERT OR IGNORE INTO crawl_queue
        (url, host, is_onion, stage, depth, priority, discovery_source, parent_url, state)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued');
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
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE && sqlite3_changes(db_) > 0;
}

std::optional<QueueItem> Storage::pop_next_queued() {
    std::lock_guard<std::mutex> lock(mu_);
    exec_sql("BEGIN IMMEDIATE;");
    const char* sel = R"SQL(
        SELECT id, url, host, is_onion, stage, depth, priority, discovery_source, parent_url, state, attempts
        FROM crawl_queue
        WHERE state = 'queued'
        ORDER BY priority DESC, id ASC
        LIMIT 1;
    )SQL";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sel, -1, &stmt, nullptr) != SQLITE_OK) {
        exec_sql("ROLLBACK;");
        return std::nullopt;
    }
    std::optional<QueueItem> item;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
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
        q.state = "in_progress";
        q.attempts = sqlite3_column_int(stmt, 10) + 1;
        item = q;
    }
    sqlite3_finalize(stmt);

    if (item.has_value()) {
        const char* upd = "UPDATE crawl_queue SET state='in_progress', attempts=attempts+1, updated_at=datetime('now') WHERE id=?;";
        sqlite3_stmt* ustmt = nullptr;
        if (sqlite3_prepare_v2(db_, upd, -1, &ustmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(ustmt, 1, item->id);
            sqlite3_step(ustmt);
            sqlite3_finalize(ustmt);
        }
    }
    exec_sql("COMMIT;");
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
}

void Storage::reset_stuck_in_progress() {
    std::lock_guard<std::mutex> lock(mu_);
    exec_sql("UPDATE crawl_queue SET state='queued' WHERE state='in_progress';");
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
    std::lock_guard<std::mutex> lock(mu_);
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
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return out;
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

std::string Storage::register_keyword_locked(int64_t site_id,
                                             const std::string& site_url,
                                             const std::string& normalized_word) {
    if (normalized_word.empty()) return "";

    std::string code;
    // 1. Check if word already exists in keyword_entries
    const char* sel = "SELECT code FROM keyword_entries WHERE word = ? LIMIT 1;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sel, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalized_word.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            code = col_text(stmt, 0);
        }
        sqlite3_finalize(stmt);
    }

    // 2. If not, create a new unique code and insert into keyword_entries
    if (code.empty()) {
        const char* ins_tmp = "INSERT INTO keyword_entries (code, word) VALUES ('__pending__', ?) RETURNING id;";
        sqlite3_stmt* istmt = nullptr;
        int64_t kw_id = 0;
        if (sqlite3_prepare_v2(db_, ins_tmp, -1, &istmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(istmt, 1, normalized_word.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(istmt) == SQLITE_ROW) {
                kw_id = sqlite3_column_int64(istmt, 0);
            }
            sqlite3_finalize(istmt);
        }
        if (kw_id > 0) {
            code = format_code(kw_id);
            const char* upd = "UPDATE keyword_entries SET code = ? WHERE id = ?;";
            sqlite3_stmt* ustmt = nullptr;
            if (sqlite3_prepare_v2(db_, upd, -1, &ustmt, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(ustmt, 1, code.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(ustmt, 2, kw_id);
                sqlite3_step(ustmt);
                sqlite3_finalize(ustmt);
            }
        }
    }

    if (code.empty()) return "";

    // 3. Store site_url as child of that code (PRIMARY KEY (code, site_id) prevents duplicates)
    const char* ins_child = "INSERT OR IGNORE INTO keyword_children (code, site_id, site_url) VALUES (?, ?, ?);";
    sqlite3_stmt* cstmt = nullptr;
    if (sqlite3_prepare_v2(db_, ins_child, -1, &cstmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(cstmt, 1, code.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(cstmt, 2, site_id);
        sqlite3_bind_text(cstmt, 3, site_url.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(cstmt);
        sqlite3_finalize(cstmt);
    }

    // 4. Store ONLY the code on the site (never raw keywords)
    const char* ins_sc = "INSERT OR IGNORE INTO site_keyword_codes (site_id, code) VALUES (?, ?);";
    sqlite3_stmt* sstmt = nullptr;
    if (sqlite3_prepare_v2(db_, ins_sc, -1, &sstmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(sstmt, 1, site_id);
        sqlite3_bind_text(sstmt, 2, code.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(sstmt);
        sqlite3_finalize(sstmt);
    }

    return code;
}

std::string Storage::register_keyword(const std::string& site_url, const std::string& keyword) {
    std::string word = normalize_word(keyword);
    if (word.empty()) return "";

    std::lock_guard<std::mutex> lock(mu_);
    exec_sql("BEGIN IMMEDIATE;");
    try {
        int64_t site_id = ensure_site_stub_locked(site_url);
        std::string code = register_keyword_locked(site_id, site_url, word);
        exec_sql("COMMIT;");
        return code;
    } catch (...) {
        exec_sql("ROLLBACK;");
        throw;
    }
}

std::vector<std::string> Storage::register_keywords_batch(const std::string& site_url,
                                                          const std::vector<std::string>& keywords) {
    std::vector<std::string> codes;
    codes.reserve(keywords.size());
    if (keywords.empty()) return codes;

    std::lock_guard<std::mutex> lock(mu_);
    exec_sql("BEGIN IMMEDIATE;");
    try {
        int64_t site_id = ensure_site_stub_locked(site_url);
        for (const auto& kw : keywords) {
            std::string word = normalize_word(kw);
            if (word.empty()) continue;
            std::string c = register_keyword_locked(site_id, site_url, word);
            if (!c.empty()) codes.push_back(std::move(c));
        }
        exec_sql("COMMIT;");
    } catch (...) {
        exec_sql("ROLLBACK;");
        throw;
    }
    return codes;
}

std::vector<std::string> Storage::get_site_codes(int64_t site_id, int limit) {
    std::lock_guard<std::mutex> lock(mu_);
    const char* sql = "SELECT code FROM site_keyword_codes WHERE site_id = ? ORDER BY code ASC LIMIT ?;";
    sqlite3_stmt* stmt = nullptr;
    std::vector<std::string> out;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
    sqlite3_bind_int64(stmt, 1, site_id);
    sqlite3_bind_int(stmt, 2, limit);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        out.push_back(col_text(stmt, 0));
    }
    sqlite3_finalize(stmt);
    return out;
}

std::optional<KeywordEntry> Storage::lookup_word(const std::string& word) {
    std::string norm = normalize_word(word);
    if (norm.empty()) return std::nullopt;
    std::lock_guard<std::mutex> lock(mu_);
    const char* sql = R"SQL(
        SELECT ke.code, ke.word, COUNT(kc.site_id)
        FROM keyword_entries ke
        LEFT JOIN keyword_children kc ON kc.code = ke.code
        WHERE ke.word = ?
        GROUP BY ke.code, ke.word
        LIMIT 1;
    )SQL";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return std::nullopt;
    sqlite3_bind_text(stmt, 1, norm.c_str(), -1, SQLITE_TRANSIENT);
    std::optional<KeywordEntry> res;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        KeywordEntry e;
        e.code = col_text(stmt, 0);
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

    std::lock_guard<std::mutex> lock(mu_);
    std::string placeholders;
    for (size_t i = 0; i < norm_words.size(); ++i) {
        if (i > 0) placeholders += ",";
        placeholders += "?";
    }

    std::string sql = R"SQL(
        SELECT s.id, s.url, s.host, s.is_onion, s.status, s.http_code, s.latency_ms, s.title,
               s.meta_description, s.server_header, s.onion_location, s.content_type,
               s.content_hash, s.depth, s.discovery_source, s.parent_url, s.artifacts_json,
               s.first_seen, s.last_checked, s.fail_count
        FROM sites s
        JOIN keyword_children kc ON kc.site_id = s.id
        JOIN keyword_entries ke ON ke.code = kc.code
        WHERE ke.word IN ()SQL" + placeholders + R"SQL()
        GROUP BY s.id
    )SQL";
    if (match_all) {
        sql += " HAVING COUNT(DISTINCT ke.code) = ? ";
    }
    sql += " ORDER BY (s.status = 'online') DESC, COUNT(DISTINCT ke.code) DESC, s.id DESC LIMIT ?;";

    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return out;
    int idx = 1;
    for (const auto& w : norm_words) {
        sqlite3_bind_text(stmt, idx++, w.c_str(), -1, SQLITE_TRANSIENT);
    }
    if (match_all) {
        sqlite3_bind_int(stmt, idx++, static_cast<int>(norm_words.size()));
    }
    sqlite3_bind_int(stmt, idx++, limit);

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        out.push_back(read_site_row(stmt));
    }
    sqlite3_finalize(stmt);
    return out;
}

std::vector<KeywordEntry> Storage::list_top_keywords(int limit) {
    std::lock_guard<std::mutex> lock(mu_);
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
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
    sqlite3_bind_int(stmt, 1, limit);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        KeywordEntry e;
        e.code = col_text(stmt, 0);
        e.word = col_text(stmt, 1);
        e.site_count = sqlite3_column_int64(stmt, 2);
        out.push_back(std::move(e));
    }
    sqlite3_finalize(stmt);
    return out;
}

Stats Storage::get_stats() {
    std::lock_guard<std::mutex> lock(mu_);
    Stats st;
    auto query_int = [this](const char* sql) -> int64_t {
        sqlite3_stmt* stmt = nullptr;
        int64_t val = 0;
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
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
    auto sites = list_sites("all", false, 100000, 0);
    std::ofstream ofs(out_path);
    if (!ofs) return false;
    ofs << "[\n";
    for (size_t i = 0; i < sites.size(); ++i) {
        const auto& s = sites[i];
        auto codes = get_site_codes(s.id, 10000);
        ofs << "  {\n"
            << "    \"id\": " << s.id << ",\n"
            << "    \"url\": \"" << json_escape(s.url) << "\",\n"
            << "    \"host\": \"" << json_escape(s.host) << "\",\n"
            << "    \"is_onion\": " << (s.is_onion ? "true" : "false") << ",\n"
            << "    \"status\": \"" << json_escape(s.status) << "\",\n"
            << "    \"http_code\": " << s.http_code << ",\n"
            << "    \"latency_ms\": " << s.latency_ms << ",\n"
            << "    \"title\": \"" << json_escape(s.title) << "\",\n"
            << "    \"discovery_source\": \"" << json_escape(s.discovery_source) << "\",\n"
            << "    \"last_checked\": \"" << json_escape(s.last_checked) << "\",\n"
            << "    \"keyword_codes\": [";
        for (size_t j = 0; j < codes.size(); ++j) {
            if (j > 0) ofs << ", ";
            ofs << "\"" << json_escape(codes[j]) << "\"";
        }
        ofs << "]\n  }" << (i + 1 < sites.size() ? "," : "") << "\n";
    }
    ofs << "]\n";
    ::chmod(out_path.c_str(), 0600);
    return true;
}

} // namespace soulfinder
