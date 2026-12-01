#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace soulfinder {

struct Config {
    std::string data_dir;
    std::string db_path;

    // Tor SOCKS5h proxy (DNS resolution inside Tor)
    std::string tor_socks_host = "127.0.0.1";
    uint16_t tor_socks_port = 9050;

    // Routing mode:
    // Hybrid (default): clearnet search/CT discovery direct; .onion strictly via Tor SOCKS5h.
    // Strict Tor-only: route EVERYTHING via Tor SOCKS5h.
    bool strict_tor_only = false;
    bool onion_only_crawl = true;
    bool allow_onion_to_clearnet_redirect = false;
    bool allow_private_ips = false; // Keep false in production (SSRF protection)

    // Crawler settings (tuned for postmarketOS aarch64)
    int threads = 4;
    int max_depth = 3;
    long connect_timeout_sec = 20;
    long request_timeout_sec = 30;
    size_t max_response_bytes = 2 * 1024 * 1024; // 2 MiB cap
    long max_redirects = 3;
    size_t max_links_per_page = 300;
    int domain_delay_ms = 1500;
    std::string user_agent = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0";

    // Hidden discovery probing
    std::vector<uint16_t> probe_ports = {80, 443, 8080, 8443};
    std::vector<std::string> probe_paths = {"/robots.txt", "/sitemap.xml", "/.well-known/security.txt"};

    static Config load_default();
    void ensure_data_dir() const;
};

} // namespace soulfinder
