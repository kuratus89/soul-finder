#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace soulfinder {

struct ParsedUrl {
    std::string scheme;   // "http" or "https"
    std::string host;     // lowercase hostname (or bracketed IPv6)
    uint16_t port = 0;    // 0 if default for scheme
    std::string path;     // starts with '/'
    bool is_onion = false;
    bool valid = false;

    std::string canonical() const;
    std::string origin() const;
};

// Parse and canonicalize http/https URLs; strips fragments (#...) and normalizes host/port.
ParsedUrl parse_and_canonicalize_url(std::string_view raw_url);

// Resolve relative URL against a base URL.
std::optional<std::string> resolve_url(const ParsedUrl& base, std::string_view href);

// Cryptographic validation of Tor v3 .onion hostname (56-char base32 + SHA3-256 checksum + version 0x03).
bool is_valid_onion_v3_host(std::string_view host);

// Checks if hostname is a .onion domain (v3 validated).
bool is_onion_host(std::string_view host);

// SSRF protection: returns true if host/IP is loopback, private, link-local, or reserved.
bool is_private_or_reserved_host(std::string_view host);

// Strip ANSI escape sequences and C0/C1 control characters to prevent Terminal Escape Injection in TUI/CLI.
std::string sanitize_for_terminal(std::string_view input, size_t max_len = 512);

// SHA-256 hex digest helper (via OpenSSL EVP).
std::string sha256_hex(std::string_view data);

} // namespace soulfinder
