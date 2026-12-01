# Security Architecture

- **Zero DNS Leaks on `.onion`**: All `.onion` requests (and all requests when `--strict-tor` is set) use `CURLPROXY_SOCKS5_HOSTNAME`, forcing hostname resolution inside Tor.
- **SSRF Protection**: Clearnet requests in Hybrid mode block loopback, private, and link-local IP ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`).
- **Redirect Isolation**: `CURLOPT_FOLLOWLOCATION` is disabled; redirects are manually validated per hop and `.onion` -> clearnet redirects are blocked by default.
- **Tor v3 Cryptographic Validation**: Every extracted `.onion` address is verified against Tor's 56-char Base32 + SHA3-256 checksum + version `0x03` specification.
- **DoS & Memory Caps**: Enforces a 2 MiB response body cap and strict connect/request timeouts.
- **Terminal Escape Injection Prevention**: All untrusted titles, headers, and URLs are stripped of ANSI escape sequences and control characters before display in the TUI/CLI.
- **Database & File Permissions**: Data directory is created with `0700` and SQLite DB / exports with `0600`.
