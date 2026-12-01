#!/bin/sh
set -eu

echo "[*] Installing SoulFinder build & runtime dependencies on postmarketOS / Alpine (aarch64)..."
sudo apk update
sudo apk add --no-cache \
    g++ make pkgconfig \
    sqlite-dev curl-dev openssl-dev ncurses-dev \
    tor

echo "[*] Enabling and starting Tor service (OpenRC)..."
if command -v rc-service >/dev/null 2>&1; then
    sudo rc-update add tor default || true
    sudo rc-service tor start || true
fi

echo "[*] Building SoulFinder native binary..."
make clean && make -j"$(nproc)"

echo "[*] Running test suite..."
make test

echo "[+] Build complete! Run ./soulfinder to open the TUI or ./soulfinder --help for CLI."
