#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace soulfinder {

struct Config {
    std::string data_dir;
    std::string db_path;
    std::string config_path;

    // Tor SOCKS5h proxy (hostname resolution happens inside Tor)
    std::string tor_socks_host = "127.0.0.1";
    uint16_t tor_socks_port = 9050;

    // Routing & Scope policy
    bool darkweb_mode = true; // true = DARKWEB (.onion focus), false = NORMAL WEB (clearnet)
    bool strict_tor_only = false;
    bool onion_only_crawl = true;
    bool include_clearnet_in_expand = false;
    bool allow_onion_to_clearnet_redirect = false;
    bool allow_private_ips = false; // Keep false in production (SSRF protection)

    // Crawler settings (tuned for postmarketOS aarch64)
    int threads = 4;
    int max_depth = -1; // -1 = infinite depth
    int max_pages_per_host = 0; // 0 = unlimited pages per website host
    int crawl_batch_limit = 0; // 0 = continuous until stopped or queue empty
    long connect_timeout_sec = 20;
    long request_timeout_sec = 30;
    size_t max_response_bytes = 2 * 1024 * 1024; // 2 MiB cap
    long max_redirects = 3;
    size_t max_links_per_page = 300;
    int domain_delay_ms = 200;
    std::string user_agent = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0";

    // Official Search APIs (optional, for Google Custom Search & self-hosted SearXNG)
    std::string google_api_key;
    std::string google_cx;
    std::string searxng_url;

    // Hidden discovery probing
    std::vector<uint16_t> probe_ports = {80, 443, 8080, 8443};
    std::vector<std::string> probe_paths = {"/robots.txt", "/sitemap.xml", "/.well-known/security.txt"};

    static Config load_default();
    bool load_from_file(const std::string& path);
    bool save() const;
    void ensure_data_dir() const;
};

} // namespace soulfinder
