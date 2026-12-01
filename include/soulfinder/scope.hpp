#pragma once

#include "soulfinder/config.hpp"
#include "soulfinder/net.hpp"
#include "soulfinder/storage.hpp"

#include <functional>
#include <string>
#include <vector>

namespace soulfinder {

struct ScopeResult {
    int engines_queried = 0;
    int urls_discovered = 0;
    int onion_urls_discovered = 0;
    std::vector<std::string> logs;
};

using ScopeLogCb = std::function<void(const std::string& msg)>;

class ScopeExpander {
public:
    ScopeExpander(const Config& cfg, Storage& storage, const NetClient& net);

    // Stage 1: Search all clearnet + darkweb engines + OSINT/related sites for keywords
    // and populate the crawl queue.
    ScopeResult expand(const std::string& keywords,
                       bool search_clearnet = true,
                       bool search_darkweb = true,
                       bool include_clearnet_results = false,
                       ScopeLogCb log_cb = nullptr);

private:
    Config cfg_;
    Storage& storage_;
    const NetClient& net_;
};

} // namespace soulfinder
