#include "soulfinder/tui.hpp"
#include "soulfinder/crawler.hpp"
#include "soulfinder/hidden_discovery.hpp"
#include "soulfinder/net.hpp"
#include "soulfinder/scope.hpp"
#include "soulfinder/security.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#if __has_include(<ncursesw/ncurses.h>)
#include <ncursesw/ncurses.h>
#else
#include <ncurses.h>
#endif
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace soulfinder {

namespace {

std::string prompt_input(int max_y, int max_x, const std::string& label) {
    timeout(-1); // Block while user types
    echo();
    curs_set(1);
    mvhline(max_y - 2, 0, ' ', max_x);
    mvprintw(max_y - 2, 1, "%s: ", label.c_str());
    refresh();
    char buf[512] = {0};
    getnstr(buf, sizeof(buf) - 1);
    noecho();
    curs_set(0);
    return std::string(buf);
}

std::vector<std::string> split_words(const std::string& s) {
    std::istringstream iss(s);
    std::vector<std::string> out;
    std::string w;
    while (iss >> w) out.push_back(w);
    return out;
}

void draw_site_modal(const SiteRecord& site, const std::vector<Bytecode>& codes) {
    int max_y, max_x;
    getmaxyx(stdscr, max_y, max_x);
    int h = std::min(max_y - 4, 24);
    int w = std::min(max_x - 4, 96);
    int y0 = (max_y - h) / 2;
    int x0 = (max_x - w) / 2;

    WINDOW* win = newwin(h, w, y0, x0);
    box(win, 0, 0);
    mvwprintw(win, 0, 2, " Site Inspector (ID %lld) ", static_cast<long long>(site.id));

    int row = 2;
    auto line = [&](const std::string& k, const std::string& v) {
        if (row >= h - 3) return;
        std::string safe = sanitize_for_terminal(v, static_cast<size_t>(w - 18));
        mvwprintw(win, row++, 2, "%-13s: %s", k.c_str(), safe.c_str());
    };

    line("URL", site.url);
    line("Host", site.host);
    line("Pages", std::to_string(site.page_count) + " section(s) indexed for this host");
    line("Type", site.is_onion ? ".onion (Tor v3)" : "Clearnet");
    line("Status", site.status + " (HTTP " + std::to_string(site.http_code) + ", " +
                       std::to_string(site.latency_ms) + "ms)");
    line("Title", site.title.empty() ? "(none)" : site.title);
    line("Description", site.meta_description.empty() ? "(none)" : site.meta_description);
    line("Server", site.server_header.empty() ? "(none)" : site.server_header);
    line("Onion-Loc", site.onion_location.empty() ? "(none)" : site.onion_location);
    line("Source", site.discovery_source + " (depth " + std::to_string(site.depth) + ")");
    line("Last Checked", site.last_checked);
    line("Artifacts", site.artifacts_json);

    if (row < h - 3) {
        std::string code_str;
        for (size_t i = 0; i < codes.size() && i < 18; ++i) {
            if (i > 0) code_str += " ";
            code_str += bytecode_to_hex(codes[i]);
        }
        if (codes.size() > 18) code_str += " ... (+" + std::to_string(codes.size() - 18) + ")";
        line("Bytecodes (" + std::to_string(codes.size()) + ")", code_str.empty() ? "(none)" : code_str);
    }

    mvwprintw(win, h - 2, 2, "Press any key to close...");
    wrefresh(win);
    wgetch(win);
    delwin(win);
}

struct SettingItem {
    std::string key;
    std::string label;
    std::string value;
    bool is_bool;
};

std::vector<SettingItem> build_settings_list(const Config& cfg) {
    return {
        {"darkweb_mode", "Darkweb Mode (true=.onion, false=normal)", cfg.darkweb_mode ? "true" : "false", true},
        {"max_depth", "Max Crawl Depth (-1=infinite)", std::to_string(cfg.max_depth), false},
        {"max_pages_per_host", "Max Pages Per Site (0=unlimited)", std::to_string(cfg.max_pages_per_host), false},
        {"threads", "Concurrent Crawlers (no max)", std::to_string(cfg.threads), false},
        {"crawl_batch_limit", "Crawl Batch Limit (0=continuous)", std::to_string(cfg.crawl_batch_limit), false},
        {"domain_delay_ms", "Per-Host Politeness Delay (ms)", std::to_string(cfg.domain_delay_ms), false},
        {"max_links_per_page", "Max Links Per Page (0=unlimited)", std::to_string(cfg.max_links_per_page), false},
        {"max_response_bytes", "Max Response Size bytes (0=unlim)", std::to_string(cfg.max_response_bytes), false},
        {"connect_timeout_sec", "Connect Timeout (sec)", std::to_string(cfg.connect_timeout_sec), false},
        {"request_timeout_sec", "Request Timeout (sec)", std::to_string(cfg.request_timeout_sec), false},
        {"max_redirects", "Max Redirect Hops", std::to_string(cfg.max_redirects), false},
        {"tor_socks_host", "Tor SOCKS5h Host", cfg.tor_socks_host, false},
        {"tor_socks_port", "Tor SOCKS5h Port", std::to_string(cfg.tor_socks_port), false},
        {"strict_tor_only", "Strict Tor-Only (all traffic)", cfg.strict_tor_only ? "true" : "false", true},
        {"onion_only_crawl", "Onion-Only Recursive Crawl", cfg.onion_only_crawl ? "true" : "false", true},
        {"include_clearnet_in_expand", "Include Clearnet in Stage 1", cfg.include_clearnet_in_expand ? "true" : "false", true},
        {"allow_onion_to_clearnet_redirect", "Allow .onion -> Clearnet Redirect", cfg.allow_onion_to_clearnet_redirect ? "true" : "false", true},
        {"google_api_key", "Google Custom Search API Key", cfg.google_api_key.empty() ? "(not set)" : cfg.google_api_key, false},
        {"google_cx", "Google Search Engine ID (cx)", cfg.google_cx.empty() ? "(not set)" : cfg.google_cx, false},
        {"searxng_url", "Self-Hosted SearXNG URL", cfg.searxng_url.empty() ? "(not set)" : cfg.searxng_url, false},
        {"user_agent", "HTTP User-Agent", cfg.user_agent, false}
    };
}

void apply_setting(Config& cfg, const std::string& key, const std::string& val) {
    try {
        if (key == "darkweb_mode") {
            cfg.darkweb_mode = !cfg.darkweb_mode;
            cfg.onion_only_crawl = cfg.darkweb_mode;
            cfg.include_clearnet_in_expand = !cfg.darkweb_mode;
        }
        else if (key == "max_depth") cfg.max_depth = std::max(-1, std::stoi(val));
        else if (key == "max_pages_per_host") cfg.max_pages_per_host = std::max(0, std::stoi(val));
        else if (key == "threads") cfg.threads = std::max(1, std::stoi(val));
        else if (key == "crawl_batch_limit") cfg.crawl_batch_limit = std::max(0, std::stoi(val));
        else if (key == "domain_delay_ms") cfg.domain_delay_ms = std::max(0, std::stoi(val));
        else if (key == "max_links_per_page") cfg.max_links_per_page = std::stoull(val);
        else if (key == "max_response_bytes") cfg.max_response_bytes = std::stoull(val);
        else if (key == "connect_timeout_sec") cfg.connect_timeout_sec = std::max(1L, std::stol(val));
        else if (key == "request_timeout_sec") cfg.request_timeout_sec = std::max(1L, std::stol(val));
        else if (key == "max_redirects") cfg.max_redirects = std::max(0L, std::stol(val));
        else if (key == "tor_socks_host" && !val.empty()) cfg.tor_socks_host = val;
        else if (key == "tor_socks_port") cfg.tor_socks_port = static_cast<uint16_t>(std::clamp(std::stoi(val), 1, 65535));
        else if (key == "strict_tor_only") cfg.strict_tor_only = !cfg.strict_tor_only;
        else if (key == "onion_only_crawl") cfg.onion_only_crawl = !cfg.onion_only_crawl;
        else if (key == "include_clearnet_in_expand") cfg.include_clearnet_in_expand = !cfg.include_clearnet_in_expand;
        else if (key == "allow_onion_to_clearnet_redirect") cfg.allow_onion_to_clearnet_redirect = !cfg.allow_onion_to_clearnet_redirect;
        else if (key == "google_api_key") cfg.google_api_key = (val == "clear" || val == "-") ? "" : val;
        else if (key == "google_cx") cfg.google_cx = (val == "clear" || val == "-") ? "" : val;
        else if (key == "searxng_url") cfg.searxng_url = (val == "clear" || val == "-") ? "" : val;
        else if (key == "user_agent" && !val.empty()) cfg.user_agent = val;
    } catch (...) {
        // Ignore invalid numeric input
    }
    cfg.save();
}

} // namespace

TuiApp::TuiApp(Config& cfg, Storage& storage)
    : cfg_(cfg), storage_(storage) {}

int TuiApp::run() {
    initscr();
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(0);

    if (has_colors()) {
        start_color();
        init_pair(1, COLOR_CYAN, COLOR_BLACK);
        init_pair(2, COLOR_GREEN, COLOR_BLACK);
        init_pair(3, COLOR_RED, COLOR_BLACK);
        init_pair(4, COLOR_YELLOW, COLOR_BLACK);
        init_pair(5, COLOR_BLACK, COLOR_CYAN);
    }

    int active_tab = 0; // 0=Sites, 1=Search, 2=Codes, 3=Log/Actions, 4=Settings
    int selected = 0;
    int filter_idx = 0;
    const char* filters[] = {"all", "online", "down", "onion"};

    std::string search_query;
    std::vector<SiteRecord> search_results;
    std::vector<KeywordEntry> search_matched_entries;
    std::mutex log_mu;
    std::vector<std::string> action_logs = {
        "SoulFinder C++20 TUI ready.",
        "Press 'e' Stage 1 expand, 'c' Start crawlers, 's' Stop crawlers, 't' Set concurrent crawlers."
    };
    auto push_log = [&](const std::string& msg) {
        std::lock_guard<std::mutex> lk(log_mu);
        action_logs.push_back(msg);
        if (action_logs.size() > 500) {
            action_logs.erase(action_logs.begin(), action_logs.begin() + 100);
        }
    };

    std::atomic<bool> crawl_active{false};
    std::unique_ptr<NetClient> bg_net;
    std::unique_ptr<Crawler> bg_crawler;
    std::thread bg_thread;

    std::atomic<bool> expand_active{false};
    std::thread expand_thread;

    auto join_bg_if_done = [&]() {
        if (!crawl_active.load() && bg_thread.joinable()) {
            bg_thread.join();
            bg_crawler.reset();
            bg_net.reset();
        }
        if (!expand_active.load() && expand_thread.joinable()) {
            expand_thread.join();
        }
    };

    auto stop_bg_crawler = [&](bool wait_join) {
        if (bg_crawler) {
            bg_crawler->stop();
        }
        if (wait_join && bg_thread.joinable()) {
            bg_thread.join();
            bg_crawler.reset();
            bg_net.reset();
            crawl_active.store(false);
        }
        if (wait_join && expand_thread.joinable()) {
            expand_thread.join();
            expand_active.store(false);
        }
    };

    bool tor_up = NetClient(cfg_).check_tor_proxy();
    bool running = true;

    Stats st{};
    std::vector<SiteRecord> sites;
    std::vector<KeywordEntry> kw_list;
    bool force_refresh_data = true;
    auto last_db_refresh = std::chrono::steady_clock::now() - std::chrono::seconds(10);

    while (running) {
        join_bg_if_done();
        timeout((crawl_active.load() || expand_active.load()) ? 500 : -1);

        auto now = std::chrono::steady_clock::now();
        bool need_db = force_refresh_data ||
                       (now - last_db_refresh >= std::chrono::seconds(2));
        if (need_db) {
            st = storage_.get_stats();
            if (active_tab == 0) {
                std::string f = filters[filter_idx];
                bool onion_only = (f == "onion");
                std::string st_filter = onion_only ? "all" : f;
                sites = storage_.list_unique_sites(st_filter, onion_only, 200, 0);
            } else if (active_tab == 2) {
                kw_list = storage_.list_top_keywords(200);
            }
            last_db_refresh = now;
            force_refresh_data = false;
        }

        int max_y, max_x;
        getmaxyx(stdscr, max_y, max_x);
        erase();

        // Header bar (Queue uses O(1) live RAM size)
        size_t live_q = storage_.queue_size();
        std::string depth_str = (cfg_.max_depth < 0) ? "INF" : std::to_string(cfg_.max_depth);
        attron(COLOR_PAIR(5));
        mvhline(0, 0, ' ', max_x);
        mvprintw(0, 1, " SOULFINDER | %s | TOR:%s | %s(%dx,D:%s) | Sites:%lld (.onion:%lld) | Queue:%zu | KW:%lld ",
                 cfg_.darkweb_mode ? "DARK" : "WEB",
                 tor_up ? "UP" : "DOWN",
                 crawl_active.load() ? "RUN" : "IDLE",
                 cfg_.threads,
                 depth_str.c_str(),
                 static_cast<long long>(st.total_sites),
                 static_cast<long long>(st.onion_sites),
                 live_q,
                 static_cast<long long>(st.total_keywords));
        attroff(COLOR_PAIR(5));

        // Tab bar
        const char* tabs[] = {"[1] Sites", "[2] Search", "[3] KW Codes", "[4] Actions/Log", "[5] Settings"};
        int col = 1;
        for (int t = 0; t < 5; ++t) {
            if (t == active_tab) attron(A_REVERSE | COLOR_PAIR(1));
            mvprintw(1, col, " %s ", tabs[t]);
            if (t == active_tab) attroff(A_REVERSE | COLOR_PAIR(1));
            col += 16;
        }
        mvhline(2, 0, ACS_HLINE, max_x);

        int list_top = 4;
        int list_height = std::max(1, max_y - 7);

        std::vector<SettingItem> settings_list;

        if (active_tab == 0) {
            std::string f = filters[filter_idx];
            mvprintw(3, 1, "Unique Sites [%s] ('f' filter, 'm' mode=%s) | Showing %zu sites | 'x'/'i' Exp/Imp",
                     f.c_str(), cfg_.darkweb_mode ? "DARKWEB" : "NORMAL", sites.size());
            if (selected >= static_cast<int>(sites.size())) selected = std::max(0, static_cast<int>(sites.size()) - 1);

            int start = std::max(0, selected - list_height / 2);
            for (int i = 0; i < list_height && (start + i) < static_cast<int>(sites.size()); ++i) {
                const auto& s = sites[start + i];
                if (start + i == selected) attron(A_REVERSE);
                int cp = (s.status == "online") ? 2 : (s.status == "pending" ? 4 : 3);
                attron(COLOR_PAIR(cp));
                mvprintw(list_top + i, 1, "%-7s", s.status.c_str());
                attroff(COLOR_PAIR(cp));
                std::string title = sanitize_for_terminal(s.title.empty() ? "(no title)" : s.title, 26);
                std::string url = sanitize_for_terminal(s.host, static_cast<size_t>(std::max(10, max_x - 54)));
                printw(" %-3d %-5s [%2dp] %-26s %s",
                       s.http_code,
                       s.is_onion ? "ONION" : "WEB",
                       s.page_count,
                       title.c_str(),
                       url.c_str());
                if (start + i == selected) attroff(A_REVERSE);
            }
        } else if (active_tab == 1) {
            mvprintw(3, 1, "Search Query: \"%s\" (press '/' to search) | %zu matches",
                     sanitize_for_terminal(search_query, 60).c_str(), search_results.size());
            if (selected >= static_cast<int>(search_results.size())) {
                selected = std::max(0, static_cast<int>(search_results.size()) - 1);
            }
            int row = list_top;
            if (!search_matched_entries.empty()) {
                std::string codes_line = "Matched Bytecodes: ";
                for (const auto& e : search_matched_entries) {
                    codes_line += e.word + "->" + bytecode_to_hex(e.code) + " (" + std::to_string(e.site_count) + ")  ";
                }
                attron(COLOR_PAIR(1));
                mvprintw(row++, 1, "%s", sanitize_for_terminal(codes_line, static_cast<size_t>(max_x - 2)).c_str());
                attroff(COLOR_PAIR(1));
            }
            int avail = std::max(1, max_y - 3 - row);
            int start = std::max(0, selected - avail / 2);
            for (int i = 0; i < avail && (start + i) < static_cast<int>(search_results.size()); ++i) {
                const auto& s = search_results[start + i];
                if (start + i == selected) attron(A_REVERSE);
                std::string title = sanitize_for_terminal(s.title.empty() ? "(no title)" : s.title, 28);
                std::string url = sanitize_for_terminal(s.url, static_cast<size_t>(std::max(10, max_x - 46)));
                mvprintw(row + i, 1, "%-7s %-6s %-28s %s",
                         s.status.c_str(),
                         s.is_onion ? "ONION" : "WEB",
                         title.c_str(),
                         url.c_str());
                if (start + i == selected) attroff(A_REVERSE);
            }
        } else if (active_tab == 2) {
            mvprintw(3, 1, "Keyword-to-Code Registry (Total: %lld words -> codes)", static_cast<long long>(st.total_keywords));
            if (selected >= static_cast<int>(kw_list.size())) selected = std::max(0, static_cast<int>(kw_list.size()) - 1);
            int start = std::max(0, selected - list_height / 2);
            for (int i = 0; i < list_height && (start + i) < static_cast<int>(kw_list.size()); ++i) {
                const auto& k = kw_list[start + i];
                if (start + i == selected) attron(A_REVERSE);
                mvprintw(list_top + i, 1, "%-12s  %-32s  child_sites=%lld",
                         bytecode_to_hex(k.code).c_str(),
                         sanitize_for_terminal(k.word, 32).c_str(),
                         static_cast<long long>(k.site_count));
                if (start + i == selected) attroff(A_REVERSE);
            }
        } else if (active_tab == 3) {
            mvprintw(3, 1, "Activity Log ('e':Expand  'h':Hidden  'c':Start  's':Stop  't':Threads=%d  'r':Recheck  'x'/'i':Exp/Imp)", cfg_.threads);
            std::lock_guard<std::mutex> lk(log_mu);
            int start = std::max(0, static_cast<int>(action_logs.size()) - list_height);
            for (int i = 0; i < list_height && (start + i) < static_cast<int>(action_logs.size()); ++i) {
                mvprintw(list_top + i, 1, "%s",
                         sanitize_for_terminal(action_logs[start + i], static_cast<size_t>(max_x - 2)).c_str());
            }
        } else {
            settings_list = build_settings_list(cfg_);
            mvprintw(3, 1, "Settings (saved to %s) | Press Enter/Space to edit or toggle",
                     sanitize_for_terminal(cfg_.config_path, 60).c_str());
            if (selected >= static_cast<int>(settings_list.size())) {
                selected = std::max(0, static_cast<int>(settings_list.size()) - 1);
            }
            int start = std::max(0, selected - list_height / 2);
            for (int i = 0; i < list_height && (start + i) < static_cast<int>(settings_list.size()); ++i) {
                const auto& item = settings_list[start + i];
                if (start + i == selected) attron(A_REVERSE);
                mvprintw(list_top + i, 1, "%-36s : %s",
                         item.label.c_str(),
                         sanitize_for_terminal(item.value, static_cast<size_t>(std::max(10, max_x - 42))).c_str());
                if (start + i == selected) attroff(A_REVERSE);
            }
        }

        // Footer
        mvhline(max_y - 3, 0, ACS_HLINE, max_x);
        attron(COLOR_PAIR(1));
        mvprintw(max_y - 1, 1, "1-5:Tab  m:Mode(%s)  /:Search  e:Expand  c:Start  s:Stop  t:Threads(%d)  d:Depth(%s)  h:Hidden  x/i:Exp/Imp  q:Quit",
                 cfg_.darkweb_mode ? "DARK" : "WEB", cfg_.threads, depth_str.c_str());
        attroff(COLOR_PAIR(1));
        refresh();

        int ch = getch();
        if (ch == ERR) {
            continue; // Periodic refresh while background crawler is running
        }
        if (ch == 'q' || ch == 'Q') {
            stop_bg_crawler(true);
            running = false;
        } else if (ch >= '1' && ch <= '5') {
            active_tab = ch - '1'; selected = 0; force_refresh_data = true;
        } else if (ch == '\t') {
            active_tab = (active_tab + 1) % 5; selected = 0; force_refresh_data = true;
        } else if (ch == KEY_DOWN || ch == 'j') {
            selected++;
        } else if (ch == KEY_UP || ch == 'k') {
            selected = std::max(0, selected - 1);
        } else if ((ch == 'f' || ch == 'F') && active_tab == 0) {
            filter_idx = (filter_idx + 1) % 4;
            selected = 0;
            force_refresh_data = true;
        } else if (ch == '\n' || ch == KEY_ENTER || ch == ' ') {
            if (active_tab == 0 && selected < static_cast<int>(sites.size())) {
                auto codes = storage_.get_host_codes(sites[selected].host, 200);
                draw_site_modal(sites[selected], codes);
            } else if (active_tab == 1 && selected < static_cast<int>(search_results.size())) {
                auto codes = storage_.get_host_codes(search_results[selected].host, 200);
                draw_site_modal(search_results[selected], codes);
            } else if (active_tab == 4 && selected < static_cast<int>(settings_list.size())) {
                const auto& item = settings_list[selected];
                if (item.is_bool) {
                    apply_setting(cfg_, item.key, "");
                } else {
                    std::string nv = prompt_input(max_y, max_x, "New value for " + item.label);
                    if (!nv.empty()) {
                        apply_setting(cfg_, item.key, nv);
                        if (item.key == "max_depth" && bg_crawler) {
                            bg_crawler->set_max_depth(cfg_.max_depth);
                        } else if (item.key == "max_pages_per_host" && bg_crawler) {
                            bg_crawler->set_max_pages_per_host(cfg_.max_pages_per_host);
                        }
                    }
                }
                tor_up = NetClient(cfg_).check_tor_proxy();
            }
        } else if (ch == '/') {
            std::string q = prompt_input(max_y, max_x, "Search words (space-separated)");
            if (!q.empty()) {
                search_query = q;
                auto words = split_words(q);
                search_matched_entries.clear();
                for (const auto& w : words) {
                    if (auto e = storage_.lookup_word(w)) search_matched_entries.push_back(*e);
                }
                search_results = storage_.search_keywords(words, true, 200);
                active_tab = 1;
                selected = 0;
            }
        } else if (ch == 'm' || ch == 'M') {
            apply_setting(cfg_, "darkweb_mode", "");
            push_log(std::string("[mode] Switched to ") +
                     (cfg_.darkweb_mode ? "DARKWEB (.onion focus; Stage 1 uses normal+darkweb to find .onion)"
                                        : "NORMAL WEB (clearnet focus)"));
        } else if (ch == 'e' || ch == 'E') {
            if (expand_active.load()) {
                active_tab = 3;
                push_log("[info] Stage 1 / Hidden Discovery is already running...");
            } else {
                std::string kw = prompt_input(max_y, max_x, "Stage 1 Keywords (searches all engines & related sites)");
                if (!kw.empty()) {
                    join_bg_if_done();
                    active_tab = 3;
                    push_log("Running Stage 1 (" + std::string(cfg_.darkweb_mode ? "DARKWEB" : "NORMAL WEB") +
                             ") for: " + kw + " ...");
                    expand_active.store(true);
                    Config cfg_copy = cfg_;
                    expand_thread = std::thread([&, cfg_copy, kw]() {
                        NetClient net(cfg_copy);
                        ScopeExpander expander(cfg_copy, storage_, net);
                        auto res = expander.expand(kw, true, cfg_copy.darkweb_mode, cfg_copy.include_clearnet_in_expand,
                                                   [&](const std::string& m) { push_log(m); });
                        push_log("Queued +" + std::to_string(res.urls_discovered) + " new URLs (" +
                                 std::to_string(res.onion_urls_discovered) + " .onion).");
                        expand_active.store(false);
                    });
                }
            }
        } else if (ch == 'h' || ch == 'H') {
            if (expand_active.load()) {
                active_tab = 3;
                push_log("[info] Stage 1 / Hidden Discovery is already running...");
            } else {
                std::string kw = prompt_input(max_y, max_x, "Hidden Discovery filter (optional)");
                join_bg_if_done();
                active_tab = 3;
                push_log("Running Hidden Discovery (CT logs, OSINT, port probes)...");
                expand_active.store(true);
                Config cfg_copy = cfg_;
                expand_thread = std::thread([&, cfg_copy, kw]() {
                    NetClient net(cfg_copy);
                    HiddenDiscoverer hd(cfg_copy, storage_, net);
                    auto r1 = hd.mine_ct_logs(kw);
                    for (const auto& l : r1.logs) push_log(l);
                    auto r2 = hd.mine_osint_leaks(kw);
                    for (const auto& l : r2.logs) push_log(l);
                    auto r3 = hd.probe_known_onion_ports(10);
                    for (const auto& l : r3.logs) push_log(l);
                    expand_active.store(false);
                });
            }
        } else if (ch == 'c' || ch == 'C') {
            active_tab = 3;
            if (crawl_active.load()) {
                push_log("[info] Crawlers already running (" + std::to_string(cfg_.threads) + " threads). Press 's' to stop.");
            } else {
                join_bg_if_done();
                push_log("[start] Launching " + std::to_string(cfg_.threads) +
                         " concurrent crawler(s) (batch=" + std::to_string(cfg_.crawl_batch_limit) +
                         ", max_depth=" + std::to_string(cfg_.max_depth) + ")...");
                bg_net = std::make_unique<NetClient>(cfg_);
                bg_crawler = std::make_unique<Crawler>(cfg_, storage_, *bg_net);
                crawl_active.store(true);
                int batch = cfg_.crawl_batch_limit;
                bg_thread = std::thread([&, batch]() {
                    bg_crawler->run(batch, [&](const std::string& msg) {
                        push_log(msg);
                    });
                    push_log("[done] Crawlers stopped. Processed=" +
                             std::to_string(bg_crawler->stats().processed.load()) +
                             " Online=" + std::to_string(bg_crawler->stats().online.load()) +
                             " Down=" + std::to_string(bg_crawler->stats().down.load()));
                    crawl_active.store(false);
                });
            }
        } else if (ch == 's' || ch == 'S') {
            active_tab = 3;
            if (crawl_active.load()) {
                push_log("[stop] Stopping crawlers gracefully (finishing in-flight requests)...");
                stop_bg_crawler(false);
            } else {
                push_log("[info] No crawlers currently running.");
            }
        } else if (ch == 't' || ch == 'T') {
            std::string val = prompt_input(max_y, max_x, "Number of concurrent crawlers");
            if (!val.empty()) {
                apply_setting(cfg_, "threads", val);
                push_log("[config] Concurrent crawlers set to " + std::to_string(cfg_.threads) +
                         (crawl_active.load() ? " (takes effect on next Start)" : ""));
            }
        } else if (ch == 'd' || ch == 'D') {
            std::string val = prompt_input(max_y, max_x, "Max crawl depth (-1=infinite, 0+=depth)");
            if (!val.empty()) {
                apply_setting(cfg_, "max_depth", val);
                if (bg_crawler) {
                    bg_crawler->set_max_depth(cfg_.max_depth);
                }
                push_log("[config] Max crawl depth updated LIVE to " +
                         (cfg_.max_depth < 0 ? std::string("infinite (-1)") : std::to_string(cfg_.max_depth)));
            }
        } else if (ch == 'r' || ch == 'R') {
            active_tab = 3;
            push_log("Rechecking known sites (up to 20)...");
            NetClient net(cfg_);
            Crawler crawler(cfg_, storage_, net);
            int n = crawler.recheck_sites(20, [&](const std::string& msg) {
                push_log(msg);
            });
            push_log("Rechecked " + std::to_string(n) + " sites.");
        } else if (ch == 'x' || ch == 'X') {
            std::string path = prompt_input(max_y, max_x, "Export single-file bundle path (e.g. backup.json)");
            if (!path.empty()) {
                active_tab = 3;
                if (storage_.export_json(path)) {
                    push_log("[ok] Exported all sites, keywords, and queue to: " + path);
                } else {
                    push_log("[fail] Could not write export file: " + path);
                }
            }
        } else if (ch == 'i' || ch == 'I') {
            std::string path = prompt_input(max_y, max_x, "Import single-file bundle path (e.g. backup.json)");
            if (!path.empty()) {
                active_tab = 3;
                auto res = storage_.import_json(path);
                if (res.ok) {
                    push_log("[ok] Imported " + std::to_string(res.sites_imported) + " sites, " +
                             std::to_string(res.keywords_linked) + " keyword links, +" +
                             std::to_string(res.queue_imported) + " queued URLs from " + path);
                } else {
                    push_log("[fail] Import error: " + res.error);
                }
            }
        }
    }

    endwin();
    return 0;
}

} // namespace soulfinder
