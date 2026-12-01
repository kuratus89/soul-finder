#include "soulfinder/parser.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <unordered_set>

namespace soulfinder {

namespace {

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

bool is_binary_or_asset_url(const std::string& url) {
    std::string low = to_lower(url);
    auto q = low.find('?');
    if (q != std::string::npos) low = low.substr(0, q);
    static const char* exts[] = {
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
        ".css", ".js", ".woff", ".woff2", ".ttf", ".eot", ".otf",
        ".mp4", ".mp3", ".webm", ".ogg", ".wav", ".avi",
        ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".pdf"
    };
    for (const char* ext : exts) {
        if (low.ends_with(ext)) return true;
    }
    return false;
}

std::string decode_basic_entities(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '&') {
            if (in.compare(i, 5, "&amp;") == 0) { out.push_back('&'); i += 4; continue; }
            if (in.compare(i, 4, "&lt;") == 0) { out.push_back('<'); i += 3; continue; }
            if (in.compare(i, 4, "&gt;") == 0) { out.push_back('>'); i += 3; continue; }
            if (in.compare(i, 6, "&quot;") == 0) { out.push_back('"'); i += 5; continue; }
            if (in.compare(i, 5, "&#39;") == 0) { out.push_back('\''); i += 4; continue; }
            if (in.compare(i, 6, "&nbsp;") == 0) { out.push_back(' '); i += 5; continue; }
        }
        out.push_back(in[i]);
    }
    return out;
}

std::string extract_attr(const std::string& tag, const std::string& attr_name) {
    std::string low = to_lower(tag);
    std::string needle = attr_name + "=";
    size_t pos = low.find(needle);
    while (pos != std::string::npos) {
        if (pos == 0 || std::isspace(static_cast<unsigned char>(low[pos - 1]))) {
            size_t vstart = pos + needle.size();
            while (vstart < tag.size() && std::isspace(static_cast<unsigned char>(tag[vstart]))) ++vstart;
            if (vstart >= tag.size()) return "";
            char q = tag[vstart];
            if (q == '"' || q == '\'') {
                size_t vend = tag.find(q, vstart + 1);
                if (vend != std::string::npos) return tag.substr(vstart + 1, vend - vstart - 1);
            } else {
                size_t vend = vstart;
                while (vend < tag.size() && !std::isspace(static_cast<unsigned char>(tag[vend])) && tag[vend] != '>') ++vend;
                return tag.substr(vstart, vend - vstart);
            }
        }
        pos = low.find(needle, pos + needle.size());
    }
    return "";
}

} // namespace

namespace {

bool is_base32_char(unsigned char c) {
    c = static_cast<unsigned char>(std::tolower(c));
    return (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7');
}

bool is_url_stop_char(unsigned char c) {
    return std::isspace(c) || c == '"' || c == '\'' || c == '<' || c == '>' ||
           c == '(' || c == ')' || c == '[' || c == ']' || c == '{' || c == '}';
}

} // namespace

std::vector<std::string> extract_onion_urls_from_text(const std::string& text) {
    std::unordered_set<std::string> seen;
    std::vector<std::string> out;

    size_t pos = 0;
    while ((pos = text.find(".onion", pos)) != std::string::npos) {
        if (pos >= 56) {
            size_t host_start = pos - 56;
            bool ok_b32 = true;
            for (size_t i = host_start; i < pos; ++i) {
                if (!is_base32_char(static_cast<unsigned char>(text[i]))) {
                    ok_b32 = false;
                    break;
                }
            }
            // Ensure it's not a 57+ char token
            if (ok_b32 && host_start > 0 && is_base32_char(static_cast<unsigned char>(text[host_start - 1]))) {
                ok_b32 = false;
            }
            if (ok_b32) {
                std::string scheme = "http://";
                if (host_start >= 8 && text.compare(host_start - 8, 8, "https://") == 0) {
                    scheme = "https://";
                }
                size_t end = pos + 6; // after ".onion"
                while (end < text.size() && !is_url_stop_char(static_cast<unsigned char>(text[end]))) {
                    ++end;
                }
                std::string full = scheme + text.substr(host_start, end - host_start);
                auto parsed = parse_and_canonicalize_url(full);
                if (parsed.valid && parsed.is_onion) {
                    std::string canon = parsed.canonical();
                    if (seen.insert(canon).second) {
                        out.push_back(std::move(canon));
                    }
                }
            }
        }
        pos += 6;
    }
    return out;
}

ParsedPage parse_html_and_text(const std::string& body,
                                 const ParsedUrl& base_url,
                                 size_t max_links) {
    ParsedPage page;
    std::unordered_set<std::string> seen_links;
    std::unordered_set<std::string> seen_words;
    std::string visible_text;
    visible_text.reserve(body.size() / 2);

    bool in_script = false;
    bool in_style = false;
    bool in_title = false;
    std::string title_buf;

    for (size_t i = 0; i < body.size();) {
        if (body[i] == '<') {
            size_t close = body.find('>', i + 1);
            if (close == std::string::npos) break;
            std::string tag = body.substr(i + 1, close - i - 1);
            std::string low_tag = to_lower(tag);

            // Trim leading spaces inside tag
            size_t ts = 0;
            while (ts < low_tag.size() && std::isspace(static_cast<unsigned char>(low_tag[ts]))) ++ts;
            std::string tag_head = low_tag.substr(ts);

            if (tag_head.starts_with("script")) in_script = true;
            else if (tag_head.starts_with("/script")) in_script = false;
            else if (tag_head.starts_with("style")) in_style = true;
            else if (tag_head.starts_with("/style")) in_style = false;
            else if (tag_head.starts_with("title")) in_title = true;
            else if (tag_head.starts_with("/title")) in_title = false;
            else if (!in_script && !in_style) {
                if (tag_head.starts_with("a ") || tag_head.starts_with("area ")) {
                    if (max_links == 0 || page.links.size() < max_links) {
                        std::string href = decode_basic_entities(extract_attr(tag, "href"));
                        if (!href.empty()) {
                            if (auto resolved = resolve_url(base_url, href)) {
                                if (!is_binary_or_asset_url(*resolved) && seen_links.insert(*resolved).second) {
                                    page.links.push_back(*resolved);
                                }
                            }
                        }
                    }
                } else if (tag_head.starts_with("meta ")) {
                    std::string name = to_lower(extract_attr(tag, "name"));
                    if (name == "description" && page.meta_description.empty()) {
                        page.meta_description = sanitize_for_terminal(
                            decode_basic_entities(extract_attr(tag, "content")), 300);
                    }
                }
            }
            visible_text.push_back(' ');
            i = close + 1;
        } else {
            if (!in_script && !in_style) {
                if (in_title && title_buf.size() < 300) {
                    title_buf.push_back(body[i]);
                }
                visible_text.push_back(body[i]);
            }
            ++i;
        }
    }

    page.title = sanitize_for_terminal(decode_basic_entities(title_buf), 200);
    page.onion_urls = extract_onion_urls_from_text(body);
    for (const auto& ou : page.onion_urls) {
        if ((max_links == 0 || page.links.size() < max_links) && seen_links.insert(ou).second) {
            page.links.push_back(ou);
        }
    }

    // Tokenize all words from visible text + title
    std::string text_all = page.title + " " + decode_basic_entities(visible_text);
    std::string cur_word;
    for (unsigned char c : text_all) {
        if (std::isalnum(c) || c == '_' || c == '-') {
            if (cur_word.size() < 64) {
                cur_word.push_back(static_cast<char>(std::tolower(c)));
            }
        } else {
            if (cur_word.size() >= 2) {
                if (seen_words.insert(cur_word).second) {
                    page.words.push_back(cur_word);
                }
            }
            cur_word.clear();
        }
    }
    if (cur_word.size() >= 2 && seen_words.insert(cur_word).second) {
        page.words.push_back(cur_word);
    }

    // Lightweight OSINT artifact indicators
    bool has_pgp = body.find("BEGIN PGP PUBLIC KEY BLOCK") != std::string::npos;
    bool has_xmr = body.find("monero:") != std::string::npos;
    bool has_btc = body.find("bitcoin:") != std::string::npos;
    std::ostringstream art;
    art << "{\"pgp\":" << (has_pgp ? "true" : "false")
        << ",\"xmr\":" << (has_xmr ? "true" : "false")
        << ",\"btc\":" << (has_btc ? "true" : "false")
        << ",\"word_count\":" << page.words.size() << "}";
    page.artifacts_json = art.str();

    return page;
}

} // namespace soulfinder
