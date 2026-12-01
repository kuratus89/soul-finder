#include "soulfinder/net.hpp"
#include "soulfinder/security.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <curl/curl.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>

namespace soulfinder {

namespace {

struct CurlGlobalInit {
    CurlGlobalInit() { curl_global_init(CURL_GLOBAL_DEFAULT); }
    ~CurlGlobalInit() { curl_global_cleanup(); }
};
static CurlGlobalInit g_curl_init;

struct WriteCtx {
    std::string* body;
    size_t max_bytes;
    bool overflow = false;
};

size_t write_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* ctx = static_cast<WriteCtx*>(userdata);
    size_t total = size * nmemb;
    if (ctx->max_bytes > 0 && ctx->body->size() + total > ctx->max_bytes) {
        size_t take = ctx->max_bytes - ctx->body->size();
        ctx->body->append(ptr, take);
        ctx->overflow = true;
        return take; // Returning < total aborts transfer cleanly
    }
    ctx->body->append(ptr, total);
    return total;
}

struct HeaderCtx {
    std::string content_type;
    std::string server;
    std::string onion_location;
    std::string alt_svc;
    std::string location;
};

std::string trim_copy(std::string s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) s.erase(s.begin());
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.pop_back();
    return s;
}

std::string lower_copy(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

size_t header_cb(char* buffer, size_t size, size_t nitems, void* userdata) {
    auto* ctx = static_cast<HeaderCtx*>(userdata);
    size_t total = size * nitems;
    std::string line(buffer, total);
    auto colon = line.find(':');
    if (colon != std::string::npos) {
        std::string key = lower_copy(trim_copy(line.substr(0, colon)));
        std::string val = trim_copy(line.substr(colon + 1));
        if (key == "content-type") ctx->content_type = val;
        else if (key == "server") ctx->server = val;
        else if (key == "onion-location") ctx->onion_location = val;
        else if (key == "alt-svc") ctx->alt_svc = val;
        else if (key == "location") ctx->location = val;
    }
    return total;
}

} // namespace

NetClient::NetClient(const Config& cfg) : cfg_(cfg) {}

std::string NetClient::url_encode(const std::string& value) {
    std::string out;
    out.reserve(value.size() * 3);
    for (unsigned char c : value) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else if (c == ' ') {
            out.push_back('+');
        } else {
            char buf[4];
            std::snprintf(buf, sizeof(buf), "%%%02X", c);
            out += buf;
        }
    }
    return out;
}

bool NetClient::check_tor_proxy() const {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    struct timeval tv {2, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg_.tor_socks_port);
    if (::inet_pton(AF_INET, cfg_.tor_socks_host.c_str(), &addr.sin_addr) != 1) {
        ::close(fd);
        return false;
    }
    bool ok = (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);
    ::close(fd);
    return ok;
}

struct ThreadCurl {
    CURL* handle = nullptr;
    ThreadCurl() { handle = curl_easy_init(); }
    ~ThreadCurl() {
        if (handle) {
            curl_easy_cleanup(handle);
            handle = nullptr;
        }
    }
};

HttpResponse NetClient::fetch_single(const std::string& url, bool use_tor, std::string& redirect_out) const {
    HttpResponse resp;
    resp.final_url = url;
    redirect_out.clear();

    thread_local ThreadCurl tcurl;
    CURL* curl = tcurl.handle;
    if (!curl) {
        resp.error_msg = "curl_easy_init failed";
        return resp;
    }
    curl_easy_reset(curl);

    WriteCtx wctx{&resp.body, cfg_.max_response_bytes, false};
    HeaderCtx hctx;

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_USERAGENT, cfg_.user_agent.c_str());
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, cfg_.connect_timeout_sec);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, cfg_.request_timeout_sec);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L); // Manual validated redirects only
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);       // Thread-safe timeouts
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, ""); // Allow gzip/deflate
    curl_easy_setopt(curl, CURLOPT_DNS_CACHE_TIMEOUT, 300L); // Cache DNS 5 min per worker
    curl_easy_setopt(curl, CURLOPT_TCP_KEEPALIVE, 1L);
    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 512L);   // Abort stalled sockets (<512 B/s)
    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 15L);     // for 15s continuously
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &wctx);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_cb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &hctx);

    if (use_tor) {
        std::string proxy = cfg_.tor_socks_host + ":" + std::to_string(cfg_.tor_socks_port);
        curl_easy_setopt(curl, CURLOPT_PROXY, proxy.c_str());
        // CRITICAL: CURLPROXY_SOCKS5_HOSTNAME forces remote DNS resolution inside Tor (zero DNS leak)
        curl_easy_setopt(curl, CURLOPT_PROXYTYPE, CURLPROXY_SOCKS5_HOSTNAME);
    }

    auto t0 = std::chrono::steady_clock::now();
    CURLcode rc = curl_easy_perform(curl);
    auto t1 = std::chrono::steady_clock::now();
    resp.latency_ms = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count());

    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    resp.http_code = static_cast<int>(code);

    resp.content_type = hctx.content_type;
    resp.server_header = hctx.server;
    resp.onion_location = hctx.onion_location;
    resp.alt_svc = hctx.alt_svc;

    if (rc == CURLE_OK || (rc == CURLE_WRITE_ERROR && wctx.overflow)) {
        if (code >= 300 && code < 400 && !hctx.location.empty()) {
            redirect_out = hctx.location;
        }
        if (code >= 200 && code < 400) {
            resp.ok = true;
            resp.status = "online";
        } else if (code >= 400) {
            resp.ok = false;
            resp.status = (code >= 500) ? "down" : "online"; // 4xx means host is reachable/online
        } else {
            resp.status = "down";
        }
    } else if (rc == CURLE_OPERATION_TIMEDOUT) {
        resp.status = "timeout";
        resp.error_msg = curl_easy_strerror(rc);
    } else {
        resp.status = "down";
        resp.error_msg = curl_easy_strerror(rc);
    }

    return resp;
}

HttpResponse NetClient::fetch(const std::string& raw_url) const {
    HttpResponse resp;
    ParsedUrl cur = parse_and_canonicalize_url(raw_url);
    if (!cur.valid) {
        resp.status = "error";
        resp.error_msg = "Invalid URL";
        return resp;
    }

    bool started_onion = cur.is_onion;

    for (long hop = 0; hop <= cfg_.max_redirects; ++hop) {
        if (!cur.is_onion && !cfg_.allow_private_ips && is_private_or_reserved_host(cur.host)) {
            resp.status = "error";
            resp.error_msg = "Blocked private/loopback host (SSRF guard)";
            resp.final_url = cur.canonical();
            return resp;
        }

        bool use_tor = cur.is_onion || cfg_.strict_tor_only;
        std::string redirect_loc;
        resp = fetch_single(cur.canonical(), use_tor, redirect_loc);

        if (redirect_loc.empty()) {
            return resp;
        }

        auto next_opt = resolve_url(cur, redirect_loc);
        if (!next_opt.has_value()) {
            return resp;
        }
        ParsedUrl next = parse_and_canonicalize_url(*next_opt);
        if (!next.valid) return resp;

        // Prevent .onion -> clearnet IP leak redirect
        if (started_onion && !next.is_onion && !cfg_.allow_onion_to_clearnet_redirect) {
            resp.error_msg = "Blocked .onion -> clearnet redirect";
            return resp;
        }
        cur = std::move(next);
    }

    resp.error_msg = "Too many redirects";
    return resp;
}

} // namespace soulfinder
