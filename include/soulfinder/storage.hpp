#pragma once

#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <sqlite3.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace soulfinder {

struct SiteRecord {
    int64_t id = 0;
    std::string url;
    std::string host;
    bool is_onion = false;
    std::string status = "pending"; // pending, online, down, timeout, error
    int http_code = 0;
    int latency_ms = 0;
    std::string title;
    std::string meta_description;
    std::string server_header;
    std::string onion_location;
    std::string content_type;
    std::string content_hash;
    int depth = 0;
    std::string discovery_source;
    std::string parent_url;
    std::string artifacts_json;
    std::string first_seen;
    std::string last_checked;
    int fail_count = 0;
    int page_count = 1; // Number of crawled sections/pages for this host when grouped
};

struct QueueItem {
    int64_t id = 0;
    std::string url;
    std::string host;
    bool is_onion = false;
    std::string stage = "seed"; // seed, crawl, hidden
    int depth = 0;
    int priority = 100;
    std::string discovery_source;
    std::string parent_url;
    std::string state = "queued";
    int attempts = 0;
};

struct QueueCandidate {
    std::string url;
    std::string host;
    bool is_onion = false;
    std::string stage = "crawl";
    int depth = 0;
    int priority = 100;
    std::string discovery_source;
    std::string parent_url;
};

using Bytecode = std::vector<uint8_t>;

// Encode a 1-based keyword ID into compact LEB128 varint bytecode (1-4 bytes).
Bytecode encode_bytecode(uint64_t id);

// Format raw binary bytecode as compact hex string for display/JSON (e.g. "0x01", "0x8001").
std::string bytecode_to_hex(const Bytecode& bc);

struct KeywordEntry {
    Bytecode code;
    std::string word;
    int64_t site_count = 0;
};

struct Stats {
    int64_t total_sites = 0;
    int64_t online_sites = 0;
    int64_t down_sites = 0;
    int64_t onion_sites = 0;
    int64_t queue_pending = 0;
    int64_t queue_done = 0;
    int64_t total_keywords = 0;
    int64_t total_keyword_links = 0;
};

struct ImportResult {
    bool ok = false;
    int sites_imported = 0;
    int queue_imported = 0;
    int64_t keywords_linked = 0;
    std::string error;
};

class Storage {
public:
    explicit Storage(const std::string& db_path);
    ~Storage();

    Storage(const Storage&) = delete;
    Storage& operator=(const Storage&) = delete;

    // Queue operations
    bool enqueue_url(const std::string& url,
                     const std::string& host,
                     bool is_onion,
                     const std::string& stage,
                     int depth,
                     int priority,
                     const std::string& discovery_source,
                     const std::string& parent_url = "");
    int enqueue_urls_batch(const std::vector<QueueCandidate>& items);

    std::optional<QueueItem> pop_next_queued();
    std::optional<QueueItem> pop_next_queued_for_host(const std::string& host);
    std::optional<QueueItem> pop_next_queued_excluding(const std::unordered_set<std::string>& busy_hosts);
    void mark_queue_done(int64_t queue_id);
    void mark_queue_failed(int64_t queue_id, bool requeue = false);
    void reset_stuck_in_progress();
    size_t queue_size();
    int get_host_crawled_count(const std::string& host);
    void drop_queued_for_host(const std::string& host);

    // Site inventory & uptime history
    int64_t upsert_site(const SiteRecord& site);
    void record_site_check(int64_t site_id, const std::string& status, int http_code,
                           int latency_ms, const std::string& error_msg = "");
    std::optional<SiteRecord> get_site_by_url(const std::string& url);
    std::optional<SiteRecord> get_site_by_id(int64_t id);
    std::vector<SiteRecord> list_sites(const std::string& status_filter = "",
                                       bool onion_only = false,
                                       int limit = 200,
                                       int offset = 0);
    // Groups same-host URLs (different sections/paths) into a single site entry with page_count
    std::vector<SiteRecord> list_unique_sites(const std::string& status_filter = "",
                                              bool onion_only = false,
                                              int limit = 200,
                                              int offset = 0);
    std::vector<std::string> get_known_onion_hosts(int limit = 500);

    // Keyword-to-Bytecode System
    // Given site_url and keyword:
    // 1. Checks if keyword already has an entry in keyword_entries.
    // 2. If not, creates a new compact binary LEB128 bytecode (BLOB) and stores it.
    // 3. Stores site_url as a child of that bytecode (no duplicate bytecode/keyword per site).
    // 4. Stores ONLY the binary bytecode in site_keyword_codes for that site.
    // 5. Returns the binary Bytecode (std::vector<uint8_t>).
    Bytecode register_keyword(const std::string& site_url, const std::string& keyword);
    std::vector<Bytecode> register_keywords_batch(const std::string& site_url,
                                                  const std::vector<std::string>& keywords);

    std::vector<Bytecode> get_site_codes(int64_t site_id, int limit = 200);
    std::vector<Bytecode> get_host_codes(const std::string& host, int limit = 200);
    std::optional<KeywordEntry> lookup_word(const std::string& word);
    std::vector<SiteRecord> search_keywords(const std::vector<std::string>& words,
                                            bool match_all = true,
                                            int limit = 200);
    std::vector<KeywordEntry> list_top_keywords(int limit = 100);

    // Stats & single-file export/import
    Stats get_stats();
    bool export_json(const std::string& out_path);
    ImportResult import_json(const std::string& in_path);

private:
    sqlite3* db_ = nullptr;
    sqlite3* read_db_ = nullptr; // Dedicated WAL read connection (never blocks on writer mu_)
    std::mutex mu_;
    std::mutex read_mu_;
    std::mutex mem_mu_;

    // Fast in-memory caches (O(1) RAM lookups, zero SQLite SELECT overhead on hot paths)
    std::unordered_map<std::string, Bytecode> kw_cache_;
    uint64_t next_kw_id_ = 1;
    std::unordered_set<std::string> seen_queue_urls_;
    std::unordered_map<std::string, std::deque<QueueItem>> host_queues_;
    std::unordered_map<std::string, int> host_crawled_counts_;

    void init_schema();
    void preload_caches_locked();
    void exec_sql(const char* sql);
    int64_t ensure_site_stub_locked(const std::string& site_url);
    Bytecode register_keyword_locked(int64_t site_id,
                                     const std::string& site_url,
                                     const std::string& normalized_word);
};

} // namespace soulfinder
