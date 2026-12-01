#include "soulfinder/tui.hpp"
#include "soulfinder/crawler.hpp"
#include "soulfinder/hidden_discovery.hpp"
#include "soulfinder/scope.hpp"
#include "soulfinder/security.hpp"

#include <algorithm>
#if __has_include(<ncursesw/ncurses.h>)
#include <ncursesw/ncurses.h>
#else
#include <ncurses.h>
#endif
#include <sstream>
#include <string>
#include <vector>

namespace soulfinder {

namespace {

std::string prompt_input(int max_y, int max_x, const std::string& label) {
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

void draw_site_modal(const SiteRecord& site, const std::vector<std::string>& codes) {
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
            code_str += codes[i];
        }
        if (codes.size() > 18) code_str += " ... (+" + std::to_string(codes.size() - 18) + ")";
        line("KW Codes (" + std::to_string(codes.size()) + ")", code_str.empty() ? "(none)" : code_str);
    }

    mvwprintw(win, h - 2, 2, "Press any key to close...");
    wrefresh(win);
    wgetch(win);
    delwin(win);
}

} // namespace

TuiApp::TuiApp(const Config& cfg, Storage& storage, const NetClient& net)
    : cfg_(cfg), storage_(storage), net_(net) {}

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

    int active_tab = 0; // 0=Sites, 1=Search, 2=Codes, 3=Log/Actions
    int selected = 0;
    int filter_idx = 0;
    const char* filters[] = {"all", "online", "down", "onion"};

    std::string search_query;
    std::vector<SiteRecord> search_results;
    std::vector<KeywordEntry> search_matched_entries;
    std::vector<std::string> action_logs = {
        "SoulFinder C++20 TUI ready (Hybrid routing: .onion -> Tor SOCKS5h).",
        "Press 'e' to expand scope, 'h' for hidden discovery, 'c' to crawl queue."
    };

    bool tor_up = net_.check_tor_proxy();
    bool running = true;

    while (running) {
        int max_y, max_x;
        getmaxyx(stdscr, max_y, max_x);
        erase();

        Stats st = storage_.get_stats();

        // Header bar
        attron(COLOR_PAIR(5));
        mvhline(0, 0, ' ', max_x);
        mvprintw(0, 1, " SOULFINDER v0.1 | TOR:%s | Sites:%lld (Up:%lld Dn:%lld .onion:%lld) | Q:%lld | KW:%lld ",
                 tor_up ? "UP" : "DOWN",
                 static_cast<long long>(st.total_sites),
                 static_cast<long long>(st.online_sites),
                 static_cast<long long>(st.down_sites),
                 static_cast<long long>(st.onion_sites),
                 static_cast<long long>(st.queue_pending),
                 static_cast<long long>(st.total_keywords));
        attroff(COLOR_PAIR(5));

        // Tab bar
        const char* tabs[] = {"[1] Sites", "[2] Search", "[3] KW Codes", "[4] Actions/Log"};
        int col = 1;
        for (int t = 0; t < 4; ++t) {
            if (t == active_tab) attron(A_REVERSE | COLOR_PAIR(1));
            mvprintw(1, col, " %s ", tabs[t]);
            if (t == active_tab) attroff(A_REVERSE | COLOR_PAIR(1));
            col += 18;
        }
        mvhline(2, 0, ACS_HLINE, max_x);

        int list_top = 4;
        int list_height = std::max(1, max_y - 7);

        std::vector<SiteRecord> sites;
        std::vector<KeywordEntry> kw_list;

        if (active_tab == 0) {
            std::string f = filters[filter_idx];
            bool onion_only = (f == "onion");
            std::string st_filter = onion_only ? "all" : f;
            sites = storage_.list_sites(st_filter, onion_only, 200, 0);
            mvprintw(3, 1, "Filter: [%s] (press 'f' to cycle) | Showing %zu sites", f.c_str(), sites.size());
            if (selected >= static_cast<int>(sites.size())) selected = std::max(0, static_cast<int>(sites.size()) - 1);

            int start = std::max(0, selected - list_height / 2);
            for (int i = 0; i < list_height && (start + i) < static_cast<int>(sites.size()); ++i) {
                const auto& s = sites[start + i];
                if (start + i == selected) attron(A_REVERSE);
                int cp = (s.status == "online") ? 2 : (s.status == "pending" ? 4 : 3);
                attron(COLOR_PAIR(cp));
                mvprintw(list_top + i, 1, "%-7s", s.status.c_str());
                attroff(COLOR_PAIR(cp));
                std::string title = sanitize_for_terminal(s.title.empty() ? "(no title)" : s.title, 28);
                std::string url = sanitize_for_terminal(s.url, static_cast<size_t>(std::max(10, max_x - 48)));
                printw(" %-3d %-6s %-28s %s",
                       s.http_code,
                       s.is_onion ? "ONION" : "WEB",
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
                std::string codes_line = "Matched Codes: ";
                for (const auto& e : search_matched_entries) {
                    codes_line += e.word + "->" + e.code + " (" + std::to_string(e.site_count) + ")  ";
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
            kw_list = storage_.list_top_keywords(200);
            mvprintw(3, 1, "Keyword-to-Code Registry (Total: %lld words -> codes)", static_cast<long long>(st.total_keywords));
            if (selected >= static_cast<int>(kw_list.size())) selected = std::max(0, static_cast<int>(kw_list.size()) - 1);
            int start = std::max(0, selected - list_height / 2);
            for (int i = 0; i < list_height && (start + i) < static_cast<int>(kw_list.size()); ++i) {
                const auto& k = kw_list[start + i];
                if (start + i == selected) attron(A_REVERSE);
                mvprintw(list_top + i, 1, "%-12s  %-32s  child_sites=%lld",
                         k.code.c_str(),
                         sanitize_for_terminal(k.word, 32).c_str(),
                         static_cast<long long>(k.site_count));
                if (start + i == selected) attroff(A_REVERSE);
            }
        } else {
            mvprintw(3, 1, "Activity Log (press 'e' expand, 'h' hidden, 'c' crawl, 'r' recheck)");
            int start = std::max(0, static_cast<int>(action_logs.size()) - list_height);
            for (int i = 0; i < list_height && (start + i) < static_cast<int>(action_logs.size()); ++i) {
                mvprintw(list_top + i, 1, "%s",
                         sanitize_for_terminal(action_logs[start + i], static_cast<size_t>(max_x - 2)).c_str());
            }
        }

        // Footer
        mvhline(max_y - 3, 0, ACS_HLINE, max_x);
        attron(COLOR_PAIR(1));
        mvprintw(max_y - 1, 1, "1-4:Tab  j/k:Move  Enter:Inspect  f:Filter  /:Search  e:Expand  h:Hidden  c:Crawl  r:Recheck  q:Quit");
        attroff(COLOR_PAIR(1));
        refresh();

        int ch = getch();
        if (ch == 'q' || ch == 'Q') {
            running = false;
        } else if (ch == '1') {
            active_tab = 0; selected = 0;
        } else if (ch == '2') {
            active_tab = 1; selected = 0;
        } else if (ch == '3') {
            active_tab = 2; selected = 0;
        } else if (ch == '4') {
            active_tab = 3; selected = 0;
        } else if (ch == '\t') {
            active_tab = (active_tab + 1) % 4; selected = 0;
        } else if (ch == KEY_DOWN || ch == 'j') {
            selected++;
        } else if (ch == KEY_UP || ch == 'k') {
            selected = std::max(0, selected - 1);
        } else if (ch == 'f' && active_tab == 0) {
            filter_idx = (filter_idx + 1) % 4;
            selected = 0;
        } else if (ch == '\n' || ch == KEY_ENTER) {
            if (active_tab == 0 && selected < static_cast<int>(sites.size())) {
                auto codes = storage_.get_site_codes(sites[selected].id, 200);
                draw_site_modal(sites[selected], codes);
            } else if (active_tab == 1 && selected < static_cast<int>(search_results.size())) {
                auto codes = storage_.get_site_codes(search_results[selected].id, 200);
                draw_site_modal(search_results[selected], codes);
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
        } else if (ch == 'e') {
            std::string kw = prompt_input(max_y, max_x, "Scope Expand Keywords");
            if (!kw.empty()) {
                active_tab = 3;
                action_logs.push_back("Expanding scope for: " + kw + " ...");
                ScopeExpander expander(cfg_, storage_, net_);
                auto res = expander.expand(kw, true, true, false);
                for (const auto& l : res.logs) action_logs.push_back(l);
                tor_up = net_.check_tor_proxy();
            }
        } else if (ch == 'h') {
            std::string kw = prompt_input(max_y, max_x, "Hidden Discovery filter (optional)");
            active_tab = 3;
            HiddenDiscoverer hd(cfg_, storage_, net_);
            auto r1 = hd.mine_ct_logs(kw);
            auto r2 = hd.mine_osint_leaks(kw);
            auto r3 = hd.probe_known_onion_ports(10);
            for (const auto& l : r1.logs) action_logs.push_back(l);
            for (const auto& l : r2.logs) action_logs.push_back(l);
            for (const auto& l : r3.logs) action_logs.push_back(l);
        } else if (ch == 'c') {
            active_tab = 3;
            action_logs.push_back("Starting crawler (up to 25 queued pages)...");
            Crawler crawler(cfg_, storage_, net_);
            crawler.run(25, [&](const std::string& msg) {
                action_logs.push_back(msg);
            });
            action_logs.push_back("Crawl batch finished.");
        } else if (ch == 'r') {
            active_tab = 3;
            action_logs.push_back("Rechecking known sites (up to 20)...");
            Crawler crawler(cfg_, storage_, net_);
            int n = crawler.recheck_sites(20, [&](const std::string& msg) {
                action_logs.push_back(msg);
            });
            action_logs.push_back("Rechecked " + std::to_string(n) + " sites.");
        }
    }

    endwin();
    return 0;
}

} // namespace soulfinder
