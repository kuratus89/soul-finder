#include "soulfinder/crawler.hpp"
#include "soulfinder/parser.hpp"
#include "soulfinder/security.hpp"

#include <thread>
#include <vector>

namespace soulfinder {

Crawler::Crawler(const Config& cfg, Storage& storage, const NetClient& net)
    : cfg_(cfg), storage_(storage), net_(net),
      max_depth_(cfg.max_depth), max_pages_per_host_(cfg.max_pages_per_host) {}

void Crawler::stop() {
    stop_requested_.store(true);
}

void Crawler::enforce_politeness(const std::string& host) {
    if (cfg_.domain_delay_ms <= 0) return;
    std::chrono::steady_clock::time_point wait_until;
    bool need_wait = false;
    {
        std::lock_guard<std::mutex> lock(host_mu_);
        auto now = std::chrono::steady_clock::now();
        auto it = host_last_hit_.find(host);
        if (it != host_last_hit_.end()) {
            auto next_allowed = it->second + std::chrono::milliseconds(cfg_.domain_delay_ms);
            if (next_allowed > now) {
                wait_until = next_allowed;
                need_wait = true;
                it->second = next_allowed;
            } else {
                it->second = now;
            }
        } else {
            host_last_hit_[host] = now;
        }
    }
    if (need_wait) {
        std::this_thread::sleep_until(wait_until);
    }
}

void Crawler::process_item(const QueueItem& item, CrawlProgressCb progress_cb) {
    enforce_politeness(item.host);

    HttpResponse resp = net_.fetch(item.url);

    SiteRecord site;
    site.url = item.url;
    site.host = item.host;
    site.is_onion = item.is_onion;
    site.status = resp.status;
    site.http_code = resp.http_code;
    site.latency_ms = resp.latency_ms;
    site.server_header = sanitize_for_terminal(resp.server_header, 128);
    site.onion_location = sanitize_for_terminal(resp.onion_location, 256);
    site.content_type = sanitize_for_terminal(resp.content_type, 128);
    site.depth = item.depth;
    site.discovery_source = item.discovery_source;
    site.parent_url = item.parent_url;

    int new_links = 0;
    size_t kw_count = 0;

    if (resp.ok && !resp.body.empty()) {
        site.content_hash = sha256_hex(resp.body);

        std::string ct_low = resp.content_type;
        for (char& c : ct_low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        bool is_indexable_text = ct_low.empty() ||
                                 ct_low.find("text/html") != std::string::npos ||
                                 ct_low.find("text/plain") != std::string::npos ||
                                 ct_low.find("xhtml") != std::string::npos ||
                                 ct_low.find("xml") != std::string::npos ||
                                 ct_low.find("json") != std::string::npos;

        std::vector<QueueCandidate> to_queue;
        if (is_indexable_text) {
            ParsedUrl base = parse_and_canonicalize_url(item.url);
            ParsedPage page = parse_html_and_text(resp.body, base, cfg_.max_links_per_page);
            site.title = page.title;
            site.meta_description = page.meta_description;
            site.artifacts_json = page.artifacts_json;

            int64_t site_id = storage_.upsert_site(site);
            storage_.record_site_check(site_id, site.status, site.http_code, site.latency_ms, resp.error_msg);

            // Register ALL keywords of this website via the Keyword-Bytecode System
            if (!page.words.empty()) {
                auto codes = storage_.register_keywords_batch(site.url, page.words);
                kw_count = codes.size();
                stats_.keywords_registered += static_cast<int64_t>(kw_count);
            }

            int md = max_depth_.load();
            int mpl = max_pages_per_host_.load();
            if (md < 0 || item.depth < md) {
                for (const auto& link : page.links) {
                    auto p = parse_and_canonicalize_url(link);
                    if (!p.valid) continue;
                    if (cfg_.onion_only_crawl && !p.is_onion) continue;
                    if (mpl > 0 && storage_.get_host_crawled_count(p.host) >= mpl) continue;
                    int prio = p.is_onion ? 120 : 80;
                    to_queue.push_back({p.canonical(), p.host, p.is_onion, "crawl",
                                        item.depth + 1, prio, "crawl", item.url});
                }
            }
        } else {
            int64_t site_id = storage_.upsert_site(site);
            storage_.record_site_check(site_id, site.status, site.http_code, site.latency_ms, resp.error_msg);
        }

        if (!resp.onion_location.empty()) {
            for (const auto& ou : extract_onion_urls_from_text(resp.onion_location)) {
                auto p = parse_and_canonicalize_url(ou);
                if (p.valid && p.is_onion) {
                    to_queue.push_back({p.canonical(), p.host, true, "hidden",
                                        item.depth + 1, 240, "header:onion-location", item.url});
                }
            }
        }

        if (!to_queue.empty()) {
            new_links = storage_.enqueue_urls_batch(to_queue);
        }

        stats_.online++;
        stats_.new_links_queued += new_links;
        storage_.mark_queue_done(item.id);
    } else {
        int64_t site_id = storage_.upsert_site(site);
        storage_.record_site_check(site_id, site.status, site.http_code, site.latency_ms, resp.error_msg);
        stats_.down++;
        storage_.mark_queue_failed(item.id, false);
    }

    int done_cnt = ++stats_.processed;
    if (progress_cb) {
        std::string err_note = (!resp.ok && !resp.error_msg.empty()) ? (" [" + resp.error_msg + "]") : "";
        progress_cb("[" + std::to_string(done_cnt) + "] " + site.status + " (" +
                    std::to_string(site.http_code) + ", " + std::to_string(site.latency_ms) + "ms) " +
                    sanitize_for_terminal(site.url, 80) + err_note +
                    " | kw_codes=" + std::to_string(kw_count) +
                    " | +links=" + std::to_string(new_links));
    }
}

void Crawler::run(int max_pages, CrawlProgressCb progress_cb) {
    stop_requested_.store(false);
    storage_.reset_stuck_in_progress();
    {
        std::lock_guard<std::mutex> lk(host_mu_);
        busy_hosts_.clear();
    }

    int n_threads = std::max(1, cfg_.threads);
    std::vector<std::thread> workers;
    workers.reserve(n_threads);

    for (int t = 0; t < n_threads; ++t) {
        workers.emplace_back([this, max_pages, &progress_cb]() {
            std::string pinned_host;
            auto release_pin = [&]() {
                if (!pinned_host.empty()) {
                    std::lock_guard<std::mutex> lk(host_mu_);
                    busy_hosts_.erase(pinned_host);
                    pinned_host.clear();
                }
            };

            while (!stop_requested_.load()) {
                if (max_pages > 0 && stats_.processed.load() >= max_pages) break;

                std::optional<QueueItem> item;
                if (!pinned_host.empty()) {
                    item = storage_.pop_next_queued_for_host(pinned_host);
                    if (!item.has_value()) {
                        release_pin();
                    }
                }

                if (!item.has_value()) {
                    std::unordered_set<std::string> busy_copy;
                    bool others_busy = false;
                    {
                        std::lock_guard<std::mutex> lk(host_mu_);
                        busy_copy = busy_hosts_;
                        others_busy = !busy_hosts_.empty();
                    }

                    item = storage_.pop_next_queued_excluding(busy_copy);
                    if (item.has_value()) {
                        bool claimed = false;
                        {
                            std::lock_guard<std::mutex> lk(host_mu_);
                            claimed = busy_hosts_.insert(item->host).second;
                            if (claimed) pinned_host = item->host;
                        }
                        if (!claimed) {
                            storage_.mark_queue_failed(item->id, true);
                            continue;
                        }
                    } else {
                        if (others_busy) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(100));
                            continue;
                        }
                        break;
                    }
                }

                int mpl = max_pages_per_host_.load();
                if (mpl > 0 && storage_.get_host_crawled_count(item->host) >= mpl) {
                    storage_.mark_queue_done(item->id);
                    storage_.drop_queued_for_host(item->host);
                    release_pin();
                    continue;
                }

                process_item(*item, progress_cb);
                if (mpl > 0 && storage_.get_host_crawled_count(item->host) >= mpl) {
                    storage_.drop_queued_for_host(item->host);
                    release_pin();
                }
            }
            release_pin();
        });
    }

    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }
}

int Crawler::recheck_sites(int limit, CrawlProgressCb progress_cb) {
    auto sites = storage_.list_sites("all", false, limit, 0);
    int checked = 0;
    for (auto& s : sites) {
        if (stop_requested_.load()) break;
        enforce_politeness(s.host);
        HttpResponse resp = net_.fetch(s.url);
        s.status = resp.status;
        s.http_code = resp.http_code;
        s.latency_ms = resp.latency_ms;
        int64_t id = storage_.upsert_site(s);
        storage_.record_site_check(id, s.status, s.http_code, s.latency_ms, resp.error_msg);
        checked++;
        if (progress_cb) {
            progress_cb("[recheck " + std::to_string(checked) + "/" + std::to_string(sites.size()) + "] " +
                        s.status + " " + sanitize_for_terminal(s.url, 80));
        }
    }
    return checked;
}

} // namespace soulfinder
