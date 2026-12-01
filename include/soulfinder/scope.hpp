#pragma once

#include "soulfinder/config.hpp"
#include "soulfinder/net.hpp"
#include "soulfinder/storage.hpp"

#include <string>
#include <vector>

namespace soulfinder {

struct ScopeResult {
    int engines_queried = 0;
    int urls_discovered = 0;
    int onion_urls_discovered = 0;
    std::vector<std::string> logs;
};

class ScopeExpander {
public:
    ScopeExpander(const Config& cfg, Storage& storage, const NetClient& net);

    // Stage 1: Search clearnet + darkweb search engines for keywords and populate the first queue.
    ScopeResult expand(const std::string& keywords,
                       bool search_clearnet = true,
                       bool search_darkweb = true,
                       bool include_clearnet_results = false);

private:
    Config cfg_;
    Storage& storage_;
    const NetClient& net_;
};

} // namespace soulfinder
