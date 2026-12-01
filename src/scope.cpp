#include "soulfinder/scope.hpp"
#include "soulfinder/parser.hpp"
#include "soulfinder/security.hpp"

#include <utility>

namespace soulfinder {

ScopeExpander::ScopeExpander(const Config& cfg, Storage& storage, const NetClient& net)
    : cfg_(cfg), storage_(storage), net_(net) {}

ScopeResult ScopeExpander::expand(const std::string& keywords,
                                  bool search_clearnet,
                                  bool search_darkweb,
                                  bool include_clearnet_results) {
    ScopeResult res;
    if (keywords.empty()) return res;

    std::string enc_kw = NetClient::url_encode(keywords);
    std::string enc_onion_kw = NetClient::url_encode(keywords + " .onion");

    struct Engine {
        std::string name;
        std::string url;
        bool is_darkweb;
    };

    std::vector<Engine> engines;
    if (search_clearnet) {
        engines.push_back({"ahmia-clearnet", "https://ahmia.fi/search/?q=" + enc_kw, false});
        engines.push_back({"ddg-onion", "https://html.duckduckgo.com/html/?q=" + enc_onion_kw, false});
        engines.push_back({"ddg-web", "https://html.duckduckgo.com/html/?q=" + enc_kw, false});
    }
    if (search_darkweb) {
        engines.push_back({
            "ahmia-onion",
            "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q=" + enc_kw,
            true
        });
    }

    for (const auto& eng : engines) {
        if (eng.is_darkweb && !net_.check_tor_proxy()) {
            res.logs.push_back("[skip] " + eng.name + ": Tor SOCKS5 proxy unreachable on " +
                               cfg_.tor_socks_host + ":" + std::to_string(cfg_.tor_socks_port));
            continue;
        }

        res.engines_queried++;
        HttpResponse resp = net_.fetch(eng.url);
        if (!resp.ok && resp.body.empty()) {
            res.logs.push_back("[fail] " + eng.name + ": " + resp.status +
                               (resp.error_msg.empty() ? "" : " (" + resp.error_msg + ")"));
            continue;
        }

        ParsedUrl base = parse_and_canonicalize_url(eng.url);
        ParsedPage page = parse_html_and_text(resp.body, base, 500);

        int added = 0;
        int added_onion = 0;

        // 1. Always enqueue any validated .onion URLs discovered in the search results
        for (const auto& ou : page.onion_urls) {
            auto p = parse_and_canonicalize_url(ou);
            if (!p.valid || !p.is_onion) continue;
            // Skip the search engine's own host
            if (p.host == base.host) continue;
            if (storage_.enqueue_url(p.canonical(), p.host, true, "seed", 0, 200, "scope:" + eng.name)) {
                added++;
                added_onion++;
            }
        }

        // 2. Optionally enqueue clearnet URLs from search results
        if (include_clearnet_results) {
            for (const auto& link : page.links) {
                auto p = parse_and_canonicalize_url(link);
                if (!p.valid || p.host == base.host) continue;
                if (!p.is_onion && storage_.enqueue_url(p.canonical(), p.host, false, "seed", 0, 150, "scope:" + eng.name)) {
                    added++;
                }
            }
        }

        res.urls_discovered += added;
        res.onion_urls_discovered += added_onion;
        res.logs.push_back("[ok] " + eng.name + ": +" + std::to_string(added) +
                           " queued (" + std::to_string(added_onion) + " .onion)");
    }

    return res;
}

} // namespace soulfinder
