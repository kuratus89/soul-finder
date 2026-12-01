#include "soulfinder/config.hpp"
#include "soulfinder/crawler.hpp"
#include "soulfinder/net.hpp"
#include "soulfinder/parser.hpp"
#include "soulfinder/security.hpp"
#include "soulfinder/storage.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace soulfinder;

namespace {

void test_security() {
    // Valid Tor v3 onion (Ahmia)
    assert(is_valid_onion_v3_host("juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion"));
    // Valid Tor v3 onion (DuckDuckGo)
    assert(is_valid_onion_v3_host("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"));
    // Invalid checksum (last char flipped)
    assert(!is_valid_onion_v3_host("juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csye.onion"));
    // Invalid length (v2)
    assert(!is_valid_onion_v3_host("3g2upl4pq6kufc4m.onion"));

    // SSRF checks
    assert(is_private_or_reserved_host("127.0.0.1"));
    assert(is_private_or_reserved_host("10.0.0.5"));
    assert(is_private_or_reserved_host("192.168.1.1"));
    assert(is_private_or_reserved_host("169.254.169.254"));
    assert(is_private_or_reserved_host("localhost"));
    assert(is_private_or_reserved_host("[::1]"));
    assert(!is_private_or_reserved_host("ahmia.fi"));

    // URL canonicalization
    auto p = parse_and_canonicalize_url("HTTPS://Example.COM:443/path#frag");
    assert(p.valid && p.canonical() == "https://example.com/path");

    // Terminal ANSI injection sanitization
    std::string dirty = "Hello \x1b[31mRED\x1b[0m\nWorld";
    std::string clean = sanitize_for_terminal(dirty);
    assert(clean.find('\x1b') == std::string::npos);
    assert(clean.find("Hello") != std::string::npos);

    std::cout << "[PASS] test_security\n";
}

void test_keyword_registry() {
    // Verify LEB128 varint bytecode encoding
    assert((encode_bytecode(1) == Bytecode{0x01}));
    assert((encode_bytecode(127) == Bytecode{0x7F}));
    assert((encode_bytecode(128) == Bytecode{0x80, 0x01}));
    assert(bytecode_to_hex(encode_bytecode(128)) == "0x8001");

    std::string db_path = "/tmp/soulfinder_test_kw.db";
    std::filesystem::remove(db_path);

    Storage st(db_path);
    std::string s1 = "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/";
    std::string s2 = "http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/";

    Bytecode c1 = st.register_keyword(s1, "Privacy");
    Bytecode c1_dup = st.register_keyword(s1, "privacy"); // Same site, same word
    Bytecode c2 = st.register_keyword(s2, "privacy");     // Different site, same word
    Bytecode c3 = st.register_keyword(s1, "tor");

    assert(!c1.empty());
    assert(c1.size() == 1); // Compact 1-byte bytecode for first keyword!
    assert(c1 == c1_dup);
    assert(c1 == c2);
    assert(c3 != c1);

    auto entry = st.lookup_word("privacy");
    assert(entry.has_value());
    assert(entry->code == c1);
    assert(entry->site_count == 2); // s1 and s2, no duplicate on s1!

    auto site1 = st.get_site_by_url(s1);
    assert(site1.has_value());
    auto codes1 = st.get_site_codes(site1->id);
    assert(codes1.size() == 2); // Only 2 codes on site1

    auto and_res = st.search_keywords({"privacy", "tor"}, true);
    assert(and_res.size() == 1 && and_res[0].url == s1);

    auto or_res = st.search_keywords({"privacy", "tor"}, false);
    assert(or_res.size() == 2);

    std::filesystem::remove(db_path);
    std::cout << "[PASS] test_keyword_registry\n";
}

void test_parser() {
    std::string html = R"(
        <html><head>
        <title>Test &amp; Onion Index</title>
        <meta name="description" content="Darkweb directory">
        <script>var secret_ignore = "should_not_index";</script>
        </head><body>
        <a href="/about">About</a>
        <p>Visit http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search</p>
        </body></html>
    )";
    auto base = parse_and_canonicalize_url("http://example.com/");
    auto page = parse_html_and_text(html, base);

    assert(page.title == "Test & Onion Index");
    assert(page.meta_description == "Darkweb directory");
    assert(page.onion_urls.size() == 1);
    assert(!page.links.empty());

    bool has_about = false, has_script_word = false, has_visit = false;
    for (const auto& w : page.words) {
        if (w == "about") has_about = true;
        if (w == "should_not_index") has_script_word = true;
        if (w == "visit") has_visit = true;
    }
    assert(has_about && has_visit && !has_script_word);
    std::cout << "[PASS] test_parser\n";
}

void test_crawler_e2e() {
    int srv = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(srv >= 0);
    int opt = 1;
    ::setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0; // Ephemeral port
    assert(::bind(srv, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(::listen(srv, 8) == 0);

    socklen_t len = sizeof(addr);
    ::getsockname(srv, reinterpret_cast<struct sockaddr*>(&addr), &len);
    uint16_t port = ntohs(addr.sin_port);

    std::atomic<bool> stop_srv{false};
    std::thread srv_thread([&]() {
        while (!stop_srv.load()) {
            struct timeval tv {0, 200000};
            fd_set fds;
            FD_ZERO(&fds);
            FD_SET(srv, &fds);
            if (::select(srv + 1, &fds, nullptr, nullptr, &tv) <= 0) continue;

            int cli = ::accept(srv, nullptr, nullptr);
            if (cli < 0) continue;
            char req[2048] = {0};
            ssize_t n = ::recv(cli, req, sizeof(req) - 1, 0);
            std::string req_s(req, n > 0 ? n : 0);

            std::string body;
            if (req_s.find("GET /page2") != std::string::npos) {
                body = "<html><title>Page Two</title><body><p>Hidden cryptography vault</p></body></html>";
            } else {
                body = "<html><title>Root Page</title><body><a href=\"/page2\">Next</a><p>Welcome explorer</p></body></html>";
            }
            std::string resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " +
                               std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
            ::send(cli, resp.data(), resp.size(), 0);
            ::close(cli);
        }
    });

    std::string db_path = "/tmp/soulfinder_test_e2e.db";
    std::filesystem::remove(db_path);

    Config cfg = Config::load_default();
    cfg.db_path = db_path;
    cfg.allow_private_ips = true;
    cfg.onion_only_crawl = false;
    cfg.domain_delay_ms = 0;
    cfg.threads = 2;

    {
        Storage st(db_path);
        NetClient net(cfg);
        std::string root_url = "http://127.0.0.1:" + std::to_string(port) + "/";
        st.enqueue_url(root_url, "127.0.0.1", false, "seed", 0, 200, "test");

        Crawler crawler(cfg, st, net);
        crawler.run(10);

        assert(crawler.stats().processed.load() == 2);
        assert(crawler.stats().online.load() == 2);

        auto res = st.search_keywords({"cryptography", "vault"}, true);
        assert(res.size() == 1);
        assert(res[0].title == "Page Two");

        // Same host with 2 sections (/, /page2) should appear as 1 unique site with page_count == 2
        auto unique = st.list_unique_sites("all", false, 50, 0);
        assert(unique.size() == 1);
        assert(unique[0].page_count == 2);

        // Verify per-host exclusive queue popping
        st.enqueue_url("http://hosta.example/1", "hosta.example", false, "crawl", 0, 100, "test");
        st.enqueue_url("http://hosta.example/2", "hosta.example", false, "crawl", 0, 100, "test");
        st.enqueue_url("http://hostb.example/1", "hostb.example", false, "crawl", 0, 100, "test");

        std::unordered_set<std::string> busy;
        auto q1 = st.pop_next_queued_excluding(busy);
        assert(q1.has_value() && q1->host == "hosta.example");
        busy.insert(q1->host);

        // Second crawler must NOT get hosta.example/2; it must get hostb.example/1
        auto q2 = st.pop_next_queued_excluding(busy);
        assert(q2.has_value() && q2->host == "hostb.example");

        // First crawler (owning hosta.example) gets hosta.example/2
        auto q1_next = st.pop_next_queued_for_host("hosta.example");
        assert(q1_next.has_value() && q1_next->url == "http://hosta.example/2");

        // Verify per-host page limit enforcement
        assert(st.get_host_crawled_count("127.0.0.1") == 2);
        st.drop_queued_for_host("hostb.example");
        assert(!st.pop_next_queued_for_host("hostb.example").has_value());
    }

    stop_srv.store(true);
    srv_thread.join();
    ::close(srv);
    std::filesystem::remove(db_path);
    std::cout << "[PASS] test_crawler_e2e\n";
}

void test_export_import_and_config() {
    std::string conf_path = "/tmp/soulfinder_test.conf";
    std::string db1 = "/tmp/soulfinder_test_exp1.db";
    std::string db2 = "/tmp/soulfinder_test_exp2.db";
    std::string bundle = "/tmp/soulfinder_test_bundle.json";
    std::filesystem::remove(conf_path);
    std::filesystem::remove(db1);
    std::filesystem::remove(db2);
    std::filesystem::remove(bundle);

    Config c1 = Config::load_default();
    c1.config_path = conf_path;
    c1.max_depth = 7;
    c1.threads = 8;
    c1.include_clearnet_in_expand = true;
    assert(c1.save());

    Config c2;
    assert(c2.load_from_file(conf_path));
    assert(c2.max_depth == 7);
    assert(c2.threads == 8);
    assert(c2.include_clearnet_in_expand == true);

    {
        Storage s1(db1);
        SiteRecord site;
        site.url = "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/";
        site.host = "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion";
        site.is_onion = true;
        site.status = "online";
        site.http_code = 200;
        site.title = "Ahmia Search";
        site.discovery_source = "scope:ahmia";
        s1.upsert_site(site);
        s1.register_keywords_batch(site.url, {"darkweb", "search", "tor"});
        s1.enqueue_url("http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/",
                       "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
                       true, "seed", 0, 200, "scope:ddg");
        assert(s1.export_json(bundle));
    }

    {
        Storage s2(db2);
        auto imp = s2.import_json(bundle);
        assert(imp.ok);
        assert(imp.sites_imported == 1);
        assert(imp.keywords_linked == 3);
        assert(imp.queue_imported == 1);

        auto found = s2.search_keywords({"darkweb", "tor"}, true);
        assert(found.size() == 1);
        assert(found[0].title == "Ahmia Search");

        auto next_q = s2.pop_next_queued();
        assert(next_q.has_value());
    }

    std::filesystem::remove(conf_path);
    std::filesystem::remove(db1);
    std::filesystem::remove(db2);
    std::filesystem::remove(bundle);
    std::cout << "[PASS] test_export_import_and_config\n";
}

} // namespace

int main() {
    test_security();
    test_keyword_registry();
    test_parser();
    test_crawler_e2e();
    test_export_import_and_config();
    std::cout << "All SoulFinder tests passed!\n";
    return 0;
}
