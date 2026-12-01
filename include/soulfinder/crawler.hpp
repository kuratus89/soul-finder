#pragma once

#include "soulfinder/config.hpp"
#include "soulfinder/net.hpp"
#include "soulfinder/storage.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace soulfinder {

struct CrawlStats {
    std::atomic<int> processed{0};
    std::atomic<int> online{0};
    std::atomic<int> down{0};
    std::atomic<int> new_links_queued{0};
    std::atomic<int64_t> keywords_registered{0};
};

using CrawlProgressCb = std::function<void(const std::string& msg)>;

class Crawler {
public:
    Crawler(const Config& cfg, Storage& storage, const NetClient& net);

    // Stage 2: Crawl queued URLs across N worker threads.
    // max_pages == 0 means drain entire queue.
    void run(int max_pages = 0, CrawlProgressCb progress_cb = nullptr);

    void stop();
    void set_max_depth(int max_depth) { max_depth_.store(max_depth); }
    int get_max_depth() const { return max_depth_.load(); }
    void set_max_pages_per_host(int limit) { max_pages_per_host_.store(limit); }
    int get_max_pages_per_host() const { return max_pages_per_host_.load(); }

    // Re-check status (online/down) of previously discovered sites.
    int recheck_sites(int limit = 50, CrawlProgressCb progress_cb = nullptr);

    const CrawlStats& stats() const { return stats_; }

private:
    Config cfg_;
    Storage& storage_;
    const NetClient& net_;
    CrawlStats stats_;
    std::atomic<bool> stop_requested_{false};
    std::atomic<int> max_depth_{-1};
    std::atomic<int> max_pages_per_host_{0};

    std::mutex host_mu_;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> host_last_hit_;
    std::unordered_set<std::string> busy_hosts_;

    void enforce_politeness(const std::string& host);
    void process_item(const QueueItem& item, CrawlProgressCb progress_cb);
};

} // namespace soulfinder
