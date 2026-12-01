#include "soulfinder/config.hpp"
#include "soulfinder/crawler.hpp"
#include "soulfinder/hidden_discovery.hpp"
#include "soulfinder/net.hpp"
#include "soulfinder/scope.hpp"
#include "soulfinder/security.hpp"
#include "soulfinder/storage.hpp"
#include "soulfinder/tui.hpp"

#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace soulfinder;

namespace {

void print_help() {
    std::cout << R"(SoulFinder v0.1.0 - Fast C++20 Darkweb (.onion) Crawler & Keyword-Code Indexer

Usage:
  soulfinder [global-options] <command> [args]

Commands:
  tui                           Launch interactive ncurses Terminal UI (default)
  expand "<keywords>"           Stage 1: Search clearnet + darkweb engines -> queue
    --clearnet-only             Only query clearnet search engines
    --darkweb-only              Only query darkweb (.onion) search engines
    --include-clearnet          Also enqueue clearnet URLs from search results
  crawl                         Stage 2: Crawl queued URLs & register keyword codes
    --max <N>                   Max pages to crawl this run (0 = drain queue)
  hidden                        Discover unlisted .onion sites (CT logs, OSINT, ports)
    --query "<kw>"              Optional keyword filter for CT/OSINT
    --probe-url <url>           Probe Onion-Location/Alt-Svc/well-known on URL
  search "<word1 word2 ...>"    Search keyword-code registry for matching websites
    --or                        Match ANY word (default is ALL words)
  list [--status online|down|all] [--onion-only]
  inspect <url_or_id>           Show full site details and assigned keyword codes
  recheck [--limit N]           Re-check online/down status of known sites
  stats                         Show database, queue, and keyword-code statistics
  export <out.json>             Export all sites and keyword codes to JSON

Global Options:
  --db <path>                   SQLite database path
  --tor-host <ip>               Tor SOCKS5h host (default: 127.0.0.1)
  --tor-port <port>             Tor SOCKS5h port (default: 9050)
  --strict-tor                  Route ALL traffic (even clearnet) over Tor SOCKS5h
  --threads <N>                 Crawler worker threads (default: 4)
  --max-depth <N>               Max crawl depth (default: 3)
  --allow-clearnet-crawl        Follow clearnet links during crawl too
)";
}

} // namespace

int main(int argc, char** argv) {
    Config cfg = Config::load_default();
    std::vector<std::string> args;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--help" || a == "-h") {
            print_help();
            return 0;
        } else if (a == "--db" && i + 1 < argc) {
            cfg.db_path = argv[++i];
        } else if (a == "--tor-host" && i + 1 < argc) {
            cfg.tor_socks_host = argv[++i];
        } else if (a == "--tor-port" && i + 1 < argc) {
            cfg.tor_socks_port = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (a == "--strict-tor") {
            cfg.strict_tor_only = true;
        } else if (a == "--threads" && i + 1 < argc) {
            cfg.threads = std::stoi(argv[++i]);
        } else if (a == "--max-depth" && i + 1 < argc) {
            cfg.max_depth = std::stoi(argv[++i]);
        } else if (a == "--allow-clearnet-crawl") {
            cfg.onion_only_crawl = false;
        } else {
            args.push_back(std::move(a));
        }
    }

    cfg.ensure_data_dir();
    Storage storage(cfg.db_path);
    NetClient net(cfg);

    std::string cmd = args.empty() ? "tui" : args[0];

    if (cmd == "tui") {
        TuiApp app(cfg, storage, net);
        return app.run();
    }

    if (cmd == "stats") {
        Stats st = storage.get_stats();
        std::cout << "Database      : " << cfg.db_path << "\n"
                  << "Tor Proxy     : " << cfg.tor_socks_host << ":" << cfg.tor_socks_port
                  << (net.check_tor_proxy() ? " (REACHABLE)" : " (UNREACHABLE)") << "\n"
                  << "Total Sites   : " << st.total_sites << " (online=" << st.online_sites
                  << ", down=" << st.down_sites << ", .onion=" << st.onion_sites << ")\n"
                  << "Crawl Queue   : pending=" << st.queue_pending << ", done=" << st.queue_done << "\n"
                  << "Keyword Codes : " << st.total_keywords << " unique words -> "
                  << st.total_keyword_links << " site links\n";
        return 0;
    }

    if (cmd == "expand") {
        if (args.size() < 2) {
            std::cerr << "Error: expand requires \"<keywords>\"\n";
            return 1;
        }
        std::string kw = args[1];
        bool clearnet = true, darkweb = true, inc_clear = false;
        for (size_t i = 2; i < args.size(); ++i) {
            if (args[i] == "--clearnet-only") darkweb = false;
            else if (args[i] == "--darkweb-only") clearnet = false;
            else if (args[i] == "--include-clearnet") inc_clear = true;
        }
        ScopeExpander expander(cfg, storage, net);
        auto res = expander.expand(kw, clearnet, darkweb, inc_clear);
        for (const auto& l : res.logs) std::cout << l << "\n";
        std::cout << "Total queued: " << res.urls_discovered
                  << " (" << res.onion_urls_discovered << " .onion)\n";
        return 0;
    }

    if (cmd == "crawl") {
        int max_pages = 0;
        for (size_t i = 1; i + 1 < args.size(); ++i) {
            if (args[i] == "--max") max_pages = std::stoi(args[i + 1]);
        }
        Crawler crawler(cfg, storage, net);
        crawler.run(max_pages, [](const std::string& msg) {
            std::cout << msg << "\n";
        });
        std::cout << "Done. Processed=" << crawler.stats().processed.load()
                  << " Online=" << crawler.stats().online.load()
                  << " Down=" << crawler.stats().down.load()
                  << " NewLinks=" << crawler.stats().new_links_queued.load()
                  << " KeywordCodes=" << crawler.stats().keywords_registered.load() << "\n";
        return 0;
    }

    if (cmd == "hidden") {
        std::string query;
        std::string probe_url;
        for (size_t i = 1; i + 1 < args.size(); ++i) {
            if (args[i] == "--query") query = args[i + 1];
            else if (args[i] == "--probe-url") probe_url = args[i + 1];
        }
        HiddenDiscoverer hd(cfg, storage, net);
        if (!probe_url.empty()) {
            auto r = hd.probe_headers_and_paths(probe_url);
            for (const auto& l : r.logs) std::cout << l << "\n";
        } else {
            auto r1 = hd.mine_ct_logs(query);
            auto r2 = hd.mine_osint_leaks(query);
            auto r3 = hd.probe_known_onion_ports(25);
            for (const auto& l : r1.logs) std::cout << l << "\n";
            for (const auto& l : r2.logs) std::cout << l << "\n";
            for (const auto& l : r3.logs) std::cout << l << "\n";
        }
        return 0;
    }

    if (cmd == "search") {
        if (args.size() < 2) {
            std::cerr << "Error: search requires \"<words>\"\n";
            return 1;
        }
        bool match_all = true;
        for (size_t i = 2; i < args.size(); ++i) {
            if (args[i] == "--or") match_all = false;
        }
        std::istringstream iss(args[1]);
        std::vector<std::string> words;
        std::string w;
        while (iss >> w) words.push_back(w);

        for (const auto& word : words) {
            if (auto e = storage.lookup_word(word)) {
                std::cout << "Code: " << e->word << " -> " << e->code
                          << " (" << e->site_count << " sites)\n";
            } else {
                std::cout << "Code: " << word << " -> (not indexed)\n";
            }
        }
        auto sites = storage.search_keywords(words, match_all, 100);
        std::cout << "\nMatching websites (" << sites.size() << "):\n";
        for (const auto& s : sites) {
            std::cout << "  [" << s.status << "] " << sanitize_for_terminal(s.url, 120)
                      << " | " << sanitize_for_terminal(s.title, 60) << "\n";
        }
        return 0;
    }

    if (cmd == "list") {
        std::string status = "all";
        bool onion_only = false;
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--status" && i + 1 < args.size()) status = args[++i];
            else if (args[i] == "--onion-only") onion_only = true;
        }
        auto sites = storage.list_sites(status, onion_only, 200, 0);
        for (const auto& s : sites) {
            std::cout << s.id << "\t" << s.status << "\t" << s.http_code << "\t"
                      << (s.is_onion ? "ONION" : "WEB") << "\t"
                      << sanitize_for_terminal(s.url, 120) << "\t"
                      << sanitize_for_terminal(s.title, 50) << "\n";
        }
        return 0;
    }

    if (cmd == "inspect") {
        if (args.size() < 2) {
            std::cerr << "Error: inspect requires <url_or_id>\n";
            return 1;
        }
        std::optional<SiteRecord> site;
        bool is_num = !args[1].empty() && std::all_of(args[1].begin(), args[1].end(), ::isdigit);
        if (is_num) site = storage.get_site_by_id(std::stoll(args[1]));
        else site = storage.get_site_by_url(args[1]);

        if (!site.has_value()) {
            std::cerr << "Site not found.\n";
            return 1;
        }
        auto codes = storage.get_site_codes(site->id, 500);
        std::cout << "ID           : " << site->id << "\n"
                  << "URL          : " << sanitize_for_terminal(site->url, 256) << "\n"
                  << "Status       : " << site->status << " (HTTP " << site->http_code
                  << ", " << site->latency_ms << "ms)\n"
                  << "Title        : " << sanitize_for_terminal(site->title, 200) << "\n"
                  << "Server       : " << sanitize_for_terminal(site->server_header, 128) << "\n"
                  << "Onion-Loc    : " << sanitize_for_terminal(site->onion_location, 256) << "\n"
                  << "Source       : " << site->discovery_source << " (depth " << site->depth << ")\n"
                  << "Artifacts    : " << site->artifacts_json << "\n"
                  << "Keyword Codes (" << codes.size() << "): ";
        for (size_t i = 0; i < codes.size(); ++i) {
            if (i > 0) std::cout << ", ";
            std::cout << codes[i];
        }
        std::cout << "\n";
        return 0;
    }

    if (cmd == "recheck") {
        int limit = 50;
        for (size_t i = 1; i + 1 < args.size(); ++i) {
            if (args[i] == "--limit") limit = std::stoi(args[i + 1]);
        }
        Crawler crawler(cfg, storage, net);
        crawler.recheck_sites(limit, [](const std::string& msg) { std::cout << msg << "\n"; });
        return 0;
    }

    if (cmd == "export") {
        if (args.size() < 2) {
            std::cerr << "Error: export requires <out.json>\n";
            return 1;
        }
        if (storage.export_json(args[1])) {
            std::cout << "Exported to " << args[1] << "\n";
            return 0;
        }
        std::cerr << "Export failed.\n";
        return 1;
    }

    std::cerr << "Unknown command: " << cmd << "\n";
    print_help();
    return 1;
}
