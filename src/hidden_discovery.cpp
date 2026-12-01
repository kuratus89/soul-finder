#include "soulfinder/hidden_discovery.hpp"
#include "soulfinder/parser.hpp"
#include "soulfinder/security.hpp"

namespace soulfinder {

HiddenDiscoverer::HiddenDiscoverer(const Config& cfg, Storage& storage, const NetClient& net)
    : cfg_(cfg), storage_(storage), net_(net) {}

int HiddenDiscoverer::enqueue_onion_list(const std::vector<std::string>& urls, const std::string& source) {
    int added = 0;
    for (const auto& u : urls) {
        auto p = parse_and_canonicalize_url(u);
        if (p.valid && p.is_onion) {
            if (storage_.enqueue_url(p.canonical(), p.host, true, "hidden", 0, 250, source)) {
                added++;
            }
        }
    }
    return added;
}

HiddenDiscoveryResult HiddenDiscoverer::mine_ct_logs(const std::string& keyword_filter) {
    HiddenDiscoveryResult res;
    std::string query = keyword_filter.empty() ? "%.onion" : ("%" + keyword_filter + "%.onion");
    std::string url = "https://crt.sh/?q=" + NetClient::url_encode(query) + "&output=json";

    HttpResponse resp = net_.fetch(url);
    if (!resp.ok && resp.body.empty()) {
        res.logs.push_back("[fail] crt.sh CT log query: " + resp.status +
                           (resp.error_msg.empty() ? "" : " (" + resp.error_msg + ")"));
        return res;
    }

    auto onions = extract_onion_urls_from_text(resp.body);
    int added = enqueue_onion_list(onions, "hidden:ct-logs");
    res.onion_urls_found += added;
    res.logs.push_back("[ok] crt.sh CT logs: extracted " + std::to_string(onions.size()) +
                       " valid v3 .onion domains, +" + std::to_string(added) + " newly queued");
    return res;
}

HiddenDiscoveryResult HiddenDiscoverer::mine_osint_leaks(const std::string& keyword_filter) {
    HiddenDiscoveryResult res;
    std::string extra = keyword_filter.empty() ? "" : (" " + keyword_filter);

    std::vector<std::pair<std::string, std::string>> sources = {
        {"osint:github", "https://html.duckduckgo.com/html/?q=" + NetClient::url_encode("site:github.com \".onion\"" + extra)},
        {"osint:pastebin", "https://html.duckduckgo.com/html/?q=" + NetClient::url_encode("site:pastebin.com \".onion\"" + extra)},
        {"osint:gist", "https://html.duckduckgo.com/html/?q=" + NetClient::url_encode("site:gist.github.com \".onion\"" + extra)}
    };

    for (const auto& [name, url] : sources) {
        HttpResponse resp = net_.fetch(url);
        if (!resp.ok && resp.body.empty()) {
            res.logs.push_back("[fail] " + name + ": " + resp.status);
            continue;
        }
        auto onions = extract_onion_urls_from_text(resp.body);
        int added = enqueue_onion_list(onions, "hidden:" + name);
        res.onion_urls_found += added;
        res.logs.push_back("[ok] " + name + ": +" + std::to_string(added) + " .onion queued");
    }
    return res;
}

HiddenDiscoveryResult HiddenDiscoverer::probe_headers_and_paths(const std::string& target_url) {
    HiddenDiscoveryResult res;
    auto base = parse_and_canonicalize_url(target_url);
    if (!base.valid) {
        res.logs.push_back("[error] Invalid target URL: " + target_url);
        return res;
    }

    HttpResponse root = net_.fetch(base.canonical());
    if (!root.onion_location.empty()) {
        auto onions = extract_onion_urls_from_text(root.onion_location);
        int added = enqueue_onion_list(onions, "hidden:onion-location");
        res.onion_urls_found += added;
        res.logs.push_back("[ok] Onion-Location header on " + base.host + ": +" + std::to_string(added));
    }
    if (!root.alt_svc.empty()) {
        auto onions = extract_onion_urls_from_text(root.alt_svc);
        int added = enqueue_onion_list(onions, "hidden:alt-svc");
        res.onion_urls_found += added;
    }

    for (const auto& path : cfg_.probe_paths) {
        HttpResponse pr = net_.fetch(base.origin() + path);
        if (pr.ok && !pr.body.empty()) {
            auto onions = extract_onion_urls_from_text(pr.body);
            int added = enqueue_onion_list(onions, "hidden:well-known");
            res.onion_urls_found += added;
        }
    }
    res.logs.push_back("[ok] Probed headers & well-known paths on " + base.host +
                       ": +" + std::to_string(res.onion_urls_found) + " .onion");
    return res;
}

HiddenDiscoveryResult HiddenDiscoverer::probe_known_onion_ports(int max_hosts) {
    HiddenDiscoveryResult res;
    if (!net_.check_tor_proxy()) {
        res.logs.push_back("[skip] Tor SOCKS5 proxy unreachable");
        return res;
    }

    auto hosts = storage_.get_known_onion_hosts(max_hosts);
    for (const auto& host : hosts) {
        for (uint16_t port : cfg_.probe_ports) {
            if (port == 80) continue; // Default port already crawled
            std::string scheme = (port == 443 || port == 8443) ? "https" : "http";
            std::string url = scheme + "://" + host + ":" + std::to_string(port) + "/";
            if (storage_.enqueue_url(url, host, true, "hidden", 0, 180, "hidden:port-probe")) {
                res.onion_urls_found++;
            }
        }
    }
    res.logs.push_back("[ok] Queued multi-port probes for " + std::to_string(hosts.size()) +
                       " known .onion hosts: +" + std::to_string(res.onion_urls_found) + " URLs");
    return res;
}

} // namespace soulfinder
