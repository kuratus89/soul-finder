#pragma once

#include "soulfinder/config.hpp"
#include "soulfinder/net.hpp"
#include "soulfinder/storage.hpp"

#include <string>
#include <vector>

namespace soulfinder {

struct HiddenDiscoveryResult {
    int onion_urls_found = 0;
    std::vector<std::string> logs;
};

class HiddenDiscoverer {
public:
    HiddenDiscoverer(const Config& cfg, Storage& storage, const NetClient& net);

    // 1. Certificate Transparency (crt.sh) mining for TLS-enabled .onion domains
    HiddenDiscoveryResult mine_ct_logs(const std::string& keyword_filter = "");

    // 2. OSINT code/paste mining (GitHub/Pastebin mentions via clearnet search)
    HiddenDiscoveryResult mine_osint_leaks(const std::string& keyword_filter = "");

    // 3. Probe Onion-Location / Alt-Svc headers & well-known paths on a clearnet or .onion URL
    HiddenDiscoveryResult probe_headers_and_paths(const std::string& target_url);

    // 4. Probe alternate ports (443, 8080, 8443, etc.) on known .onion hosts
    HiddenDiscoveryResult probe_known_onion_ports(int max_hosts = 25);

private:
    Config cfg_;
    Storage& storage_;
    const NetClient& net_;

    int enqueue_onion_list(const std::vector<std::string>& urls, const std::string& source);
};

} // namespace soulfinder
