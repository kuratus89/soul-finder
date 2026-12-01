#include "soulfinder/security.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cctype>
#include <cstring>
#include <openssl/evp.h>
#include <sstream>
#include <vector>

namespace soulfinder {

namespace {

std::string to_lower(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

int base32_char_val(char c) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= '2' && c <= '7') return 26 + (c - '2');
    return -1;
}

bool decode_base32(std::string_view input, std::vector<uint8_t>& out) {
    out.clear();
    uint32_t buffer = 0;
    int bits_left = 0;
    for (char c : input) {
        if (c == '=') break;
        int val = base32_char_val(c);
        if (val < 0) return false;
        buffer = (buffer << 5) | static_cast<uint32_t>(val);
        bits_left += 5;
        if (bits_left >= 8) {
            bits_left -= 8;
            out.push_back(static_cast<uint8_t>((buffer >> bits_left) & 0xFF));
        }
    }
    return true;
}

bool is_ipv4_private(uint32_t ip_host_order) {
    uint8_t a = (ip_host_order >> 24) & 0xFF;
    uint8_t b = (ip_host_order >> 16) & 0xFF;
    if (a == 0) return true;                          // 0.0.0.0/8
    if (a == 10) return true;                         // 10.0.0.0/8
    if (a == 127) return true;                        // 127.0.0.0/8
    if (a == 169 && b == 254) return true;            // 169.254.0.0/16
    if (a == 172 && (b >= 16 && b <= 31)) return true;// 172.16.0.0/12
    if (a == 192 && b == 168) return true;            // 192.168.0.0/16
    if (a == 100 && (b >= 64 && b <= 127)) return true;// 100.64.0.0/10 CGNAT
    if (a >= 224) return true;                        // Multicast / reserved
    return false;
}

} // namespace

bool is_valid_onion_v3_host(std::string_view host) {
    std::string h = to_lower(host);
    if (h.size() <= 6) return false;
    if (h.substr(h.size() - 6) != ".onion") return false;
    std::string label = h.substr(0, h.size() - 6);

    // Strip any subdomain if present (take rightmost label before .onion)
    auto dot = label.rfind('.');
    if (dot != std::string::npos) {
        label = label.substr(dot + 1);
    }

    // Tor v3 onion address is exactly 56 base32 chars -> 35 bytes
    if (label.size() != 56) return false;
    std::vector<uint8_t> decoded;
    if (!decode_base32(label, decoded) || decoded.size() != 35) return false;

    uint8_t version = decoded[34];
    if (version != 0x03) return false;

    // CHECKSUM = H(".onion checksum" || PUBKEY || VERSION)[:2] using SHA3-256
    static constexpr char prefix[] = ".onion checksum";
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return false;

    std::array<uint8_t, 32> digest{};
    unsigned int dlen = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha3_256(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, prefix, sizeof(prefix) - 1) == 1 &&
              EVP_DigestUpdate(ctx, decoded.data(), 32) == 1 &&
              EVP_DigestUpdate(ctx, &version, 1) == 1 &&
              EVP_DigestFinal_ex(ctx, digest.data(), &dlen) == 1;
    EVP_MD_CTX_free(ctx);

    if (!ok || dlen < 2) return false;
    return decoded[32] == digest[0] && decoded[33] == digest[1];
}

bool is_onion_host(std::string_view host) {
    return is_valid_onion_v3_host(host);
}

bool is_private_or_reserved_host(std::string_view host) {
    std::string h = to_lower(host);
    if (h.empty()) return true;
    if (h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") || h.ends_with(".internal")) {
        return true;
    }

    // Strip brackets for IPv6
    if (h.front() == '[' && h.back() == ']' && h.size() > 2) {
        h = h.substr(1, h.size() - 2);
    }

    struct in_addr ipv4 {};
    if (inet_pton(AF_INET, h.c_str(), &ipv4) == 1) {
        return is_ipv4_private(ntohl(ipv4.s_addr));
    }

    struct in6_addr ipv6 {};
    if (inet_pton(AF_INET6, h.c_str(), &ipv6) == 1) {
        // ::1 loopback or :: unspecified
        bool all_zero = true;
        for (int i = 0; i < 15; ++i) {
            if (ipv6.s6_addr[i] != 0) { all_zero = false; break; }
        }
        if (all_zero && (ipv6.s6_addr[15] == 0 || ipv6.s6_addr[15] == 1)) return true;
        // fc00::/7 ULA
        if ((ipv6.s6_addr[0] & 0xFE) == 0xFC) return true;
        // fe80::/10 link-local
        if (ipv6.s6_addr[0] == 0xFE && (ipv6.s6_addr[1] & 0xC0) == 0x80) return true;
        // ::ffff:0:0/96 IPv4-mapped
        bool v4mapped = true;
        for (int i = 0; i < 10; ++i) if (ipv6.s6_addr[i] != 0) v4mapped = false;
        if (v4mapped && ipv6.s6_addr[10] == 0xFF && ipv6.s6_addr[11] == 0xFF) {
            uint32_t mapped = (static_cast<uint32_t>(ipv6.s6_addr[12]) << 24) |
                              (static_cast<uint32_t>(ipv6.s6_addr[13]) << 16) |
                              (static_cast<uint32_t>(ipv6.s6_addr[14]) << 8) |
                              static_cast<uint32_t>(ipv6.s6_addr[15]);
            return is_ipv4_private(mapped);
        }
    }
    return false;
}

ParsedUrl parse_and_canonicalize_url(std::string_view raw_url) {
    ParsedUrl res;
    // Trim whitespace
    while (!raw_url.empty() && std::isspace(static_cast<unsigned char>(raw_url.front()))) raw_url.remove_prefix(1);
    while (!raw_url.empty() && std::isspace(static_cast<unsigned char>(raw_url.back()))) raw_url.remove_suffix(1);

    auto scheme_end = raw_url.find("://");
    if (scheme_end == std::string_view::npos) return res;

    res.scheme = to_lower(raw_url.substr(0, scheme_end));
    if (res.scheme != "http" && res.scheme != "https") return res;

    std::string_view rest = raw_url.substr(scheme_end + 3);
    // Drop fragment
    auto frag = rest.find('#');
    if (frag != std::string_view::npos) rest = rest.substr(0, frag);

    auto slash = rest.find('/');
    std::string_view authority = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
    std::string_view path_part = (slash == std::string_view::npos) ? std::string_view("/") : rest.substr(slash);

    // Reject userinfo@host (phishing/credential leak)
    if (authority.find('@') != std::string_view::npos) return res;
    if (authority.empty()) return res;

    std::string_view host_sv = authority;
    uint16_t port = 0;

    if (authority.front() == '[') {
        auto close_br = authority.find(']');
        if (close_br == std::string_view::npos) return res;
        host_sv = authority.substr(0, close_br + 1);
        if (close_br + 1 < authority.size()) {
            if (authority[close_br + 1] != ':') return res;
            std::string_view port_sv = authority.substr(close_br + 2);
            if (port_sv.empty()) return res;
            unsigned long p = 0;
            for (char c : port_sv) {
                if (!std::isdigit(static_cast<unsigned char>(c))) return res;
                p = p * 10 + (c - '0');
                if (p > 65535) return res;
            }
            port = static_cast<uint16_t>(p);
        }
    } else {
        auto colon = authority.rfind(':');
        if (colon != std::string_view::npos) {
            host_sv = authority.substr(0, colon);
            std::string_view port_sv = authority.substr(colon + 1);
            if (port_sv.empty()) return res;
            unsigned long p = 0;
            for (char c : port_sv) {
                if (!std::isdigit(static_cast<unsigned char>(c))) return res;
                p = p * 10 + (c - '0');
                if (p > 65535) return res;
            }
            port = static_cast<uint16_t>(p);
        }
    }

    res.host = to_lower(host_sv);
    if (res.host.empty()) return res;
    if ((res.scheme == "http" && port == 80) || (res.scheme == "https" && port == 443)) {
        port = 0;
    }
    res.port = port;
    res.path = path_part.empty() ? "/" : std::string(path_part);
    res.is_onion = is_valid_onion_v3_host(res.host);
    res.valid = true;
    return res;
}

std::string ParsedUrl::origin() const {
    std::string out = scheme + "://" + host;
    if (port != 0) {
        out += ":" + std::to_string(port);
    }
    return out;
}

std::string ParsedUrl::canonical() const {
    return origin() + path;
}

std::optional<std::string> resolve_url(const ParsedUrl& base, std::string_view href) {
    while (!href.empty() && std::isspace(static_cast<unsigned char>(href.front()))) href.remove_prefix(1);
    while (!href.empty() && std::isspace(static_cast<unsigned char>(href.back()))) href.remove_suffix(1);
    if (href.empty()) return std::nullopt;
    if (href.front() == '#') return std::nullopt;

    std::string lower_prefix = to_lower(href.substr(0, std::min<size_t>(href.size(), 12)));
    if (lower_prefix.starts_with("javascript:") || lower_prefix.starts_with("mailto:") ||
        lower_prefix.starts_with("data:") || lower_prefix.starts_with("tel:")) {
        return std::nullopt;
    }

    if (href.starts_with("http://") || href.starts_with("https://")) {
        auto parsed = parse_and_canonicalize_url(href);
        if (!parsed.valid) return std::nullopt;
        return parsed.canonical();
    }
    if (href.starts_with("//")) {
        auto parsed = parse_and_canonicalize_url(base.scheme + ":" + std::string(href));
        if (!parsed.valid) return std::nullopt;
        return parsed.canonical();
    }
    if (href.front() == '/') {
        auto parsed = parse_and_canonicalize_url(base.origin() + std::string(href));
        if (!parsed.valid) return std::nullopt;
        return parsed.canonical();
    }

    // Relative to current directory
    std::string base_path = base.path;
    auto q = base_path.find('?');
    if (q != std::string::npos) base_path = base_path.substr(0, q);
    auto last_slash = base_path.rfind('/');
    std::string dir = (last_slash == std::string::npos) ? "/" : base_path.substr(0, last_slash + 1);
    auto parsed = parse_and_canonicalize_url(base.origin() + dir + std::string(href));
    if (!parsed.valid) return std::nullopt;
    return parsed.canonical();
}

std::string sanitize_for_terminal(std::string_view input, size_t max_len) {
    std::string out;
    out.reserve(std::min(input.size(), max_len));
    bool in_esc = false;
    for (size_t i = 0; i < input.size() && out.size() < max_len; ++i) {
        unsigned char c = static_cast<unsigned char>(input[i]);
        if (c == 0x1B) { // ESC
            in_esc = true;
            continue;
        }
        if (in_esc) {
            // Skip CSI/ANSI sequence until final byte 0x40..0x7E
            if (c >= 0x40 && c <= 0x7E) in_esc = false;
            continue;
        }
        if (c < 0x20 || c == 0x7F) {
            if (c == '\t' || c == '\n' || c == '\r') out.push_back(' ');
            continue;
        }
        out.push_back(static_cast<char>(c));
    }
    return out;
}

std::string sha256_hex(std::string_view data) {
    std::array<uint8_t, 32> digest{};
    unsigned int len = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return "";
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
        EVP_DigestUpdate(ctx, data.data(), data.size()) == 1 &&
        EVP_DigestFinal_ex(ctx, digest.data(), &len) == 1) {
        EVP_MD_CTX_free(ctx);
        std::ostringstream oss;
        oss << std::hex;
        for (unsigned int i = 0; i < len; ++i) {
            oss.width(2);
            oss.fill('0');
            oss << static_cast<int>(digest[i]);
        }
        return oss.str();
    }
    EVP_MD_CTX_free(ctx);
    return "";
}

} // namespace soulfinder
