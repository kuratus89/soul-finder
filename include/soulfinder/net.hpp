#pragma once

#include "soulfinder/config.hpp"

#include <string>
#include <unordered_map>

namespace soulfinder {

struct HttpResponse {
    bool ok = false;
    std::string status = "error"; // online, down, timeout, error
    int http_code = 0;
    int latency_ms = 0;
    std::string final_url;
    std::string content_type;
    std::string server_header;
    std::string onion_location;
    std::string alt_svc;
    std::string body;
    std::string error_msg;
};

class NetClient {
public:
    explicit NetClient(const Config& cfg);
    ~NetClient() = default;

    // Fetch a URL with Tor SOCKS5h (for .onion or strict_tor_only), SSRF checks,
    // safe manual redirect validation, and response size cap.
    HttpResponse fetch(const std::string& raw_url) const;

    // Quick Tor proxy connectivity check (verifies Tor SOCKS5 port is reachable).
    bool check_tor_proxy() const;

    static std::string url_encode(const std::string& value);

private:
    Config cfg_;
    HttpResponse fetch_single(const std::string& url, bool use_tor, std::string& redirect_out) const;
};

} // namespace soulfinder
