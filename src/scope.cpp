#include "soulfinder/scope.hpp"
#include "soulfinder/parser.hpp"
#include "soulfinder/security.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <mutex>
#include <thread>
#include <unordered_set>
#include <utility>

namespace soulfinder {

namespace {

std::string url_decode(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size() &&
            std::isxdigit(static_cast<unsigned char>(s[i + 1])) &&
            std::isxdigit(static_cast<unsigned char>(s[i + 2]))) {
            int hi = std::isdigit(static_cast<unsigned char>(s[i + 1])) ? (s[i + 1] - '0') : (std::tolower(static_cast<unsigned char>(s[i + 1])) - 'a' + 10);
            int lo = std::isdigit(static_cast<unsigned char>(s[i + 2])) ? (s[i + 2] - '0') : (std::tolower(static_cast<unsigned char>(s[i + 2])) - 'a' + 10);
            out.push_back(static_cast<char>((hi << 4) | lo));
            i += 2;
        } else if (s[i] == '+') {
            out.push_back(' ');
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

// Unwrap DuckDuckGo /l/?uddg=<encoded_url> and Google /url?q=<encoded_url> links
std::string unwrap_search_link(const std::string& link) {
    auto pos = link.find("uddg=");
    if (pos != std::string::npos) {
        size_t start = pos + 5;
        size_t end = link.find('&', start);
        std::string enc = (end == std::string::npos) ? link.substr(start) : link.substr(start, end - start);
        return url_decode(enc);
    }
    auto gpos = link.find("/url?q=");
    if (gpos != std::string::npos) {
        size_t start = gpos + 7;
        size_t end = link.find('&', start);
        std::string enc = (end == std::string::npos) ? link.substr(start) : link.substr(start, end - start);
        return url_decode(enc);
    }
    return link;
}

bool is_search_engine_host(const std::string& host) {
    return host.find("google.") != std::string::npos ||
           host.find("gstatic.com") != std::string::npos ||
           host.find("googleapis.com") != std::string::npos ||
           host.find("duckduckgo.com") != std::string::npos ||
           host.find("bing.com") != std::string::npos ||
           host.find("microsoft.com") != std::string::npos ||
           host.find("yahoo.com") != std::string::npos ||
           host.find("yandex.") != std::string::npos ||
           host.find("brave.com") != std::string::npos ||
           host.find("startpage.com") != std::string::npos ||
           host.find("ecosia.org") != std::string::npos ||
           host.find("qwant.com") != std::string::npos ||
           host.find("mojeek.com") != std::string::npos ||
           host.find("ahmia.fi") != std::string::npos ||
           host.find("wikipedia.org") != std::string::npos ||
           host.find("algolia.com") != std::string::npos ||
           host.find("w3.org") != std::string::npos;
}

} // namespace

ScopeExpander::ScopeExpander(const Config& cfg, Storage& storage, const NetClient& net)
    : cfg_(cfg), storage_(storage), net_(net) {}

ScopeResult ScopeExpander::expand(const std::string& keywords,
                                  bool search_clearnet,
                                  bool search_darkweb,
                                  bool include_clearnet_results,
                                  ScopeLogCb log_cb) {
    ScopeResult res;
    if (keywords.empty()) return res;

    auto emit = [&](const std::string& msg) {
        res.logs.push_back(msg);
        if (log_cb) log_cb(msg);
    };

    std::string enc_kw = NetClient::url_encode(keywords);
    std::string enc_onion_kw = NetClient::url_encode(keywords + " onion");
    std::string enc_dot_onion_kw = NetClient::url_encode(keywords + " .onion");

    struct Engine {
        std::string name;
        std::string url;
        bool is_darkweb;
    };

    std::vector<Engine> engines;
    if (search_clearnet) {
        // Official Google Custom Search JSON API (when google_api_key & google_cx are configured)
        if (!cfg_.google_api_key.empty() && !cfg_.google_cx.empty()) {
            std::string gq = include_clearnet_results ? enc_kw : enc_dot_onion_kw;
            std::string base_gapi = "https://www.googleapis.com/customsearch/v1?key=" +
                                    NetClient::url_encode(cfg_.google_api_key) +
                                    "&cx=" + NetClient::url_encode(cfg_.google_cx) +
                                    "&q=" + gq + "&num=10";
            engines.push_back({"google-api-p1", base_gapi, false});
            engines.push_back({"google-api-p2", base_gapi + "&start=11", false});
        }
        // Self-hosted SearXNG JSON API (when searxng_url is configured)
        if (!cfg_.searxng_url.empty()) {
            std::string sx = cfg_.searxng_url;
            while (!sx.empty() && sx.back() == '/') sx.pop_back();
            engines.push_back({"searxng-json", sx + "/search?q=" + (include_clearnet_results ? enc_kw : enc_onion_kw) + "&format=json", false});
        }
        // Clearnet Search Engines & OSINT Sources
        engines.push_back({"google-web", "https://www.google.com/search?q=" + enc_kw + "&num=20", false});
        engines.push_back({"google-onion", "https://www.google.com/search?q=" + enc_dot_onion_kw + "&num=20", false});
        engines.push_back({"bing-web", "https://www.bing.com/search?q=" + enc_kw, false});
        engines.push_back({"bing-onion", "https://www.bing.com/search?q=" + enc_onion_kw, false});
        engines.push_back({"ddg-web", "https://html.duckduckgo.com/html/?q=" + enc_kw, false});
        engines.push_back({"ddg-onion", "https://html.duckduckgo.com/html/?q=" + enc_dot_onion_kw, false});
        engines.push_back({"yahoo", "https://search.yahoo.com/search?p=" + (include_clearnet_results ? enc_kw : enc_onion_kw), false});
        engines.push_back({"yandex", "https://yandex.com/search/?text=" + (include_clearnet_results ? enc_kw : enc_onion_kw), false});
        engines.push_back({"brave", "https://search.brave.com/search?q=" + (include_clearnet_results ? enc_kw : enc_onion_kw), false});
        engines.push_back({"startpage", "https://www.startpage.com/sp/search?query=" + (include_clearnet_results ? enc_kw : enc_onion_kw), false});
        engines.push_back({"ecosia", "https://www.ecosia.org/search?q=" + (include_clearnet_results ? enc_kw : enc_onion_kw), false});
        engines.push_back({"mojeek", "https://www.mojeek.com/search?q=" + (include_clearnet_results ? enc_kw : enc_onion_kw), false});
        engines.push_back({"qwant", "https://api.qwant.com/v3/search/web?count=15&q=" + (include_clearnet_results ? enc_kw : enc_onion_kw) + "&locale=en_US", false});
        // Darkweb Indexers, OSINT & Community Sources
        engines.push_back({"ahmia-clearnet", "https://ahmia.fi/search/?q=" + enc_kw, false});
        engines.push_back({"reddit", "https://www.reddit.com/search.json?q=" + (include_clearnet_results ? enc_kw : enc_onion_kw) + "&limit=25", false});
        engines.push_back({"hackernews", "https://hn.algolia.com/api/v1/search?query=" + enc_kw + "&hitsPerPage=15", false});
        engines.push_back({"github-repos", "https://api.github.com/search/repositories?q=" + (include_clearnet_results ? enc_kw : enc_onion_kw) + "&per_page=15", false});
        engines.push_back({"ddg-github", "https://html.duckduckgo.com/html/?q=" + NetClient::url_encode("site:github.com " + keywords + (include_clearnet_results ? "" : " .onion")), false});
        engines.push_back({"ddg-pastebin", "https://html.duckduckgo.com/html/?q=" + NetClient::url_encode("site:pastebin.com " + keywords + (include_clearnet_results ? "" : " .onion")), false});
        engines.push_back({"wikipedia", "https://en.wikipedia.org/w/api.php?action=opensearch&search=" + enc_kw + "&limit=10", false});
    }
    if (search_darkweb) {
        engines.push_back({
            "ahmia-onion",
            "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q=" + enc_kw,
            true
        });
        engines.push_back({
            "torch-onion",
            "http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion/cgi-bin/omega/omega?P=" + enc_kw,
            true
        });
        engines.push_back({
            "onionland-onion",
            "http://3bbad7fauom4d6sgppalyqddsqbf5u5p56b5k5uk2zxsy3d6ey2jobad.onion/search?q=" + enc_kw,
            true
        });
        engines.push_back({
            "tor66-onion",
            "http://tor66sewebgixwhcqfnp5inzp5x5uohhdy3kvtnyfxc2e5mxiuh34iid.onion/search?q=" + enc_kw,
            true
        });
    }

    bool tor_reachable = search_darkweb ? net_.check_tor_proxy() : false;
    Config fast_cfg = cfg_;
    fast_cfg.connect_timeout_sec = std::min<long>(cfg_.connect_timeout_sec, 8L);
    fast_cfg.request_timeout_sec = std::min<long>(cfg_.request_timeout_sec, 12L);
    NetClient fast_net(fast_cfg);

    std::vector<std::string> related_clearnet_pages;
    std::unordered_set<std::string> seen_related;
    std::mutex scope_mu;
    std::atomic<size_t> next_idx{0};
    std::atomic<int> total_queried{0};
    std::atomic<int> total_discovered{0};
    std::atomic<int> total_onion{0};

    int n_workers = std::min<int>(8, std::max<int>(1, static_cast<int>(engines.size())));
    std::vector<std::thread> workers;
    workers.reserve(n_workers);

    for (int w = 0; w < n_workers; ++w) {
        workers.emplace_back([&]() {
            while (true) {
                size_t idx = next_idx.fetch_add(1);
                if (idx >= engines.size()) break;
                const auto& eng = engines[idx];

                if (eng.is_darkweb && !tor_reachable) {
                    std::lock_guard<std::mutex> lk(scope_mu);
                    emit("[skip] " + eng.name + ": Tor SOCKS5 proxy unreachable");
                    continue;
                }

                total_queried++;
                HttpResponse resp = fast_net.fetch(eng.url);
                if (!resp.ok && resp.body.empty()) {
                    std::lock_guard<std::mutex> lk(scope_mu);
                    emit("[skip] " + eng.name + ": " + resp.status +
                         (resp.error_msg.empty() ? "" : " (" + resp.error_msg + ")"));
                    continue;
                }

                ParsedUrl base = parse_and_canonicalize_url(eng.url);
                ParsedPage page = parse_html_and_text(resp.body, base, 500);

                int added = 0;
                int added_onion = 0;

                for (const auto& ou : page.onion_urls) {
                    auto p = parse_and_canonicalize_url(ou);
                    if (!p.valid || !p.is_onion || p.host == base.host) continue;
                    if (storage_.enqueue_url(p.canonical(), p.host, true, "seed", 0, 200, "scope:" + eng.name)) {
                        added++;
                        added_onion++;
                    }
                }

                std::vector<std::string> local_related;
                for (const auto& raw_link : page.links) {
                    std::string unwrapped = unwrap_search_link(raw_link);
                    auto p = parse_and_canonicalize_url(unwrapped);
                    if (!p.valid || p.host == base.host || p.is_onion) continue;
                    if (is_search_engine_host(p.host)) continue;

                    if (include_clearnet_results) {
                        if (storage_.enqueue_url(p.canonical(), p.host, false, "seed", 0, 150, "scope:" + eng.name)) {
                            added++;
                        }
                    }
                    local_related.push_back(p.canonical());
                }

                if (resp.content_type.find("json") != std::string::npos || eng.name == "reddit" ||
                    eng.name == "github-repos" || eng.name == "wikipedia" ||
                    eng.name == "hackernews" || eng.name == "qwant" ||
                    eng.name.starts_with("google-api") || eng.name == "searxng-json") {
                    size_t pos = 0;
                    while ((pos = resp.body.find("https://", pos)) != std::string::npos) {
                        size_t end = pos;
                        while (end < resp.body.size() && resp.body[end] != '"' && resp.body[end] != '\\' &&
                               !std::isspace(static_cast<unsigned char>(resp.body[end]))) {
                            ++end;
                        }
                        std::string u = resp.body.substr(pos, end - pos);
                        auto p = parse_and_canonicalize_url(u);
                        if (p.valid && !p.is_onion && !is_search_engine_host(p.host)) {
                            if (include_clearnet_results) {
                                if (storage_.enqueue_url(p.canonical(), p.host, false, "seed", 0, 140, "scope:" + eng.name)) {
                                    added++;
                                }
                            }
                            local_related.push_back(p.canonical());
                        }
                        pos = end;
                    }
                }

                total_discovered += added;
                total_onion += added_onion;
                {
                    std::lock_guard<std::mutex> lk(scope_mu);
                    for (const auto& r : local_related) {
                        if (related_clearnet_pages.size() >= 8) break;
                        if (seen_related.insert(r).second) related_clearnet_pages.push_back(r);
                    }
                    emit("[ok] " + eng.name + ": +" + std::to_string(added) +
                         " queued (" + std::to_string(added_onion) + " .onion)");
                }
            }
        });
    }
    for (auto& t : workers) {
        if (t.joinable()) t.join();
    }

    res.engines_queried = total_queried.load();
    res.urls_discovered = total_discovered.load();
    res.onion_urls_discovered = total_onion.load();

    // 3. Related-Site 1-Hop Harvest: in Darkweb mode, inspect top related clearnet pages in parallel
    if (search_clearnet && !include_clearnet_results && !related_clearnet_pages.empty()) {
        std::atomic<int> harvested{0};
        std::vector<std::thread> hthreads;
        for (const auto& rel_url : related_clearnet_pages) {
            hthreads.emplace_back([&, rel_url]() {
                HttpResponse r = fast_net.fetch(rel_url);
                if (!r.ok || r.body.empty()) return;
                for (const auto& ou : extract_onion_urls_from_text(r.body)) {
                    auto p = parse_and_canonicalize_url(ou);
                    if (p.valid && p.is_onion) {
                        if (storage_.enqueue_url(p.canonical(), p.host, true, "seed", 0, 210, "scope:related-harvest", rel_url)) {
                            harvested++;
                        }
                    }
                }
            });
        }
        for (auto& ht : hthreads) if (ht.joinable()) ht.join();
        int h = harvested.load();
        res.urls_discovered += h;
        res.onion_urls_discovered += h;
        emit("[ok] related-pages harvest (" + std::to_string(related_clearnet_pages.size()) +
             " pages): +" + std::to_string(h) + " .onion queued");
    }

    return res;
}

} // namespace soulfinder
