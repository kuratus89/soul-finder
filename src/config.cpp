#include "soulfinder/config.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/stat.h>

namespace fs = std::filesystem;

namespace soulfinder {

namespace {

std::string trim(std::string s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) s.erase(s.begin());
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.pop_back();
    return s;
}

bool parse_bool(const std::string& v) {
    return v == "1" || v == "true" || v == "yes" || v == "on";
}

} // namespace

Config Config::load_default() {
    Config cfg;
    const char* xdg = std::getenv("XDG_DATA_HOME");
    const char* home = std::getenv("HOME");
    fs::path base;
    if (xdg && *xdg) {
        base = fs::path(xdg);
    } else if (home && *home) {
        base = fs::path(home) / ".local" / "share";
    } else {
        base = fs::path(".");
    }
    fs::path dir = base / "soulfinder";
    cfg.data_dir = dir.string();
    cfg.db_path = (dir / "soulfinder.db").string();
    cfg.config_path = (dir / "soulfinder.conf").string();
    cfg.load_from_file(cfg.config_path);
    return cfg;
}

bool Config::load_from_file(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs) return false;
    std::string line;
    while (std::getline(ifs, line)) {
        line = trim(line);
        if (line.empty() || line.front() == '#') continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = trim(line.substr(0, eq));
        std::string v = trim(line.substr(eq + 1));
        try {
            if (k == "tor_socks_host") tor_socks_host = v;
            else if (k == "tor_socks_port") tor_socks_port = static_cast<uint16_t>(std::stoi(v));
            else if (k == "darkweb_mode") {
                darkweb_mode = parse_bool(v);
                onion_only_crawl = darkweb_mode;
                include_clearnet_in_expand = !darkweb_mode;
            }
            else if (k == "strict_tor_only") strict_tor_only = parse_bool(v);
            else if (k == "onion_only_crawl") onion_only_crawl = parse_bool(v);
            else if (k == "include_clearnet_in_expand") include_clearnet_in_expand = parse_bool(v);
            else if (k == "allow_onion_to_clearnet_redirect") allow_onion_to_clearnet_redirect = parse_bool(v);
            else if (k == "threads") threads = std::max(1, std::stoi(v));
            else if (k == "max_depth") max_depth = std::max(-1, std::stoi(v));
            else if (k == "max_pages_per_host") max_pages_per_host = std::max(0, std::stoi(v));
            else if (k == "crawl_batch_limit") crawl_batch_limit = std::max(0, std::stoi(v));
            else if (k == "connect_timeout_sec") connect_timeout_sec = std::max(1L, std::stol(v));
            else if (k == "request_timeout_sec") request_timeout_sec = std::max(1L, std::stol(v));
            else if (k == "max_response_bytes") max_response_bytes = std::stoull(v);
            else if (k == "max_redirects") max_redirects = std::max(0L, std::stol(v));
            else if (k == "max_links_per_page") max_links_per_page = std::stoull(v);
            else if (k == "domain_delay_ms") domain_delay_ms = std::max(0, std::stoi(v));
            else if (k == "user_agent" && !v.empty()) user_agent = v;
            else if (k == "google_api_key") google_api_key = v;
            else if (k == "google_cx") google_cx = v;
            else if (k == "searxng_url") searxng_url = v;
        } catch (...) {
            // Ignore malformed numeric values in config
        }
    }
    return true;
}

bool Config::save() const {
    if (config_path.empty()) return false;
    ensure_data_dir();
    std::ofstream ofs(config_path);
    if (!ofs) return false;
    ofs << "# SoulFinder Configuration\n"
        << "darkweb_mode=" << (darkweb_mode ? "true" : "false") << "\n"
        << "tor_socks_host=" << tor_socks_host << "\n"
        << "tor_socks_port=" << tor_socks_port << "\n"
        << "strict_tor_only=" << (strict_tor_only ? "true" : "false") << "\n"
        << "onion_only_crawl=" << (onion_only_crawl ? "true" : "false") << "\n"
        << "include_clearnet_in_expand=" << (include_clearnet_in_expand ? "true" : "false") << "\n"
        << "allow_onion_to_clearnet_redirect=" << (allow_onion_to_clearnet_redirect ? "true" : "false") << "\n"
        << "threads=" << threads << "\n"
        << "max_depth=" << max_depth << "\n"
        << "max_pages_per_host=" << max_pages_per_host << "\n"
        << "crawl_batch_limit=" << crawl_batch_limit << "\n"
        << "connect_timeout_sec=" << connect_timeout_sec << "\n"
        << "request_timeout_sec=" << request_timeout_sec << "\n"
        << "max_response_bytes=" << max_response_bytes << "\n"
        << "max_redirects=" << max_redirects << "\n"
        << "max_links_per_page=" << max_links_per_page << "\n"
        << "domain_delay_ms=" << domain_delay_ms << "\n"
        << "user_agent=" << user_agent << "\n"
        << "google_api_key=" << google_api_key << "\n"
        << "google_cx=" << google_cx << "\n"
        << "searxng_url=" << searxng_url << "\n";
    ::chmod(config_path.c_str(), 0600);
    return true;
}

void Config::ensure_data_dir() const {
    std::error_code ec;
    fs::create_directories(data_dir, ec);
    ::chmod(data_dir.c_str(), 0700);
}

} // namespace soulfinder
