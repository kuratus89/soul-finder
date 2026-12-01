#pragma once

#include "soulfinder/security.hpp"

#include <string>
#include <vector>

namespace soulfinder {

struct ParsedPage {
    std::string title;
    std::string meta_description;
    std::vector<std::string> links;       // Resolved canonical URLs
    std::vector<std::string> onion_urls;  // Validated v3 .onion URLs found anywhere in text/HTML
    std::vector<std::string> words;       // Unique normalized words on page
    std::string artifacts_json;           // PGP, emails, crypto indicators
};

// Fast C++ HTML/text parser. Never executes scripts or fetches subresources.
ParsedPage parse_html_and_text(const std::string& body,
                                 const ParsedUrl& base_url,
                                 size_t max_links = 300);

// Extract all validated v3 .onion URLs from arbitrary text (e.g., search results, CT logs, pastes).
std::vector<std::string> extract_onion_urls_from_text(const std::string& text);

} // namespace soulfinder
