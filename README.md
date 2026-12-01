# SoulFinder

Fast, security-hardened **C++20** darkweb (`.onion`) & clearnet scope-expanding web crawler, **Keyword-to-Code inverted registry**, hidden-service discoverer, and **ncurses Terminal UI (TUI)** — built for **postmarketOS (aarch64)** and Linux.

## Key Features

1. **Two-Stage Scope Expansion & Recursive Crawling**
   - **Stage 1 (`expand`)**: Queries clearnet search engines (DuckDuckGo, Ahmia clearnet) and darkweb search engines (Ahmia `.onion` over Tor SOCKS5h) for your keywords, populating the initial crawl queue (`stage='seed'`).
   - **Stage 2 (`crawl`)**: Multi-threaded crawler with per-host politeness delays, depth limits, and automatic discovery of new `.onion` and web links.
2. **Hidden / Unlisted `.onion` Discovery (`hidden`)**
   - **Certificate Transparency (`crt.sh`)**: Discovers TLS-enabled `.onion` domains even if never linked on any website or search engine.
   - **OSINT Code & Paste Mining**: Scans public GitHub/Gist/Pastebin references for leaked `.onion` URLs.
   - **Header & Well-Known Probing**: Inspects `Onion-Location`, `Alt-Svc`, `/robots.txt`, `/sitemap.xml`, and `/.well-known/security.txt`.
   - **Multi-Port Probing**: Probes alternate ports (`443`, `8080`, `8443`) on known `.onion` hosts.
   - *(Note: Tor v3 `.onion` addresses use 256-bit Ed25519 keys + blinded HSDir descriptors, so brute-forcing random v3 addresses is mathematically infeasible; SoulFinder focuses on real-world side-channels and leaks.)*
3. **Keyword-to-Code System (`keyword_entries` -> `keyword_children`)**
   - Instead of storing raw keywords on each website, the crawler sends `(site_url, keyword)` to the registry.
   - The system checks if the word exists; if not, it generates a unique code (`SF-000001`, ...), stores `site_url` as a child of that code, and returns the code to the crawler.
   - Database constraints (`PRIMARY KEY(code, site_id)`) guarantee no duplicate keyword/code per website.
4. **Uptime & Site Documentation**
   - Tracks `online`, `down`, `timeout`, HTTP status code, latency (ms), `<title>`, `<meta name="description">`, `Server` header, `Onion-Location`, SHA-256 content hash, discovery source, and historical check logs (`site_checks`).
5. **Fast ncurses TUI + Scriptable CLI + Live Settings**
   - Browse sites, filter by `online`/`down`/`.onion`, inspect keyword codes, run multi-word searches, and trigger crawls over SSH or on a postmarketOS phone.
   - Edit `max_depth`, `threads`, Tor proxy, timeouts, and scope policies live in the `[5] Settings` tab (persisted to `soulfinder.conf`) or via `soulfinder config set <key> <value>`.
   - **Single-File Export & Import**: Export all found sites, metadata, indexed keywords, and pending queue to a single JSON bundle (`export backup.json` or `x` in TUI) and import/merge it into any database (`import backup.json` or `i` in TUI).

## Build on postmarketOS (aarch64) / Alpine Linux

```sh
chmod +x scripts/build_pmos.sh
./scripts/build_pmos.sh
```

Or manually:
```sh
sudo apk add g++ make pkgconfig sqlite-dev curl-dev openssl-dev ncurses-dev tor
sudo rc-service tor start
make -j$(nproc)
make test
```

## Quick Start

```sh
# 1. Launch interactive Terminal UI
./soulfinder

# 2. Or use CLI:
./soulfinder expand "privacy forum"
./soulfinder hidden --query "privacy"
./soulfinder crawl --max 50
./soulfinder search "privacy pgp"
./soulfinder inspect 1
./soulfinder stats
./soulfinder config set max_depth 5
./soulfinder export backup.json
./soulfinder import backup.json
```
