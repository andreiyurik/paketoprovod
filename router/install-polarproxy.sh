#!/bin/sh
set -eu

INSTALL_DIR="/mnt/lab/bin"
ARCHIVE_PATH="/tmp/polarproxy-arm64.tar.gz"
DOWNLOAD_URL="https://www.netresec.com/?download=PolarProxy_linux-arm64"
GLIBC_LOADER="/lib/ld-linux-aarch64.so.1"

require_glibc_loader() {
    if [ ! -e "$GLIBC_LOADER" ]; then
        echo "PolarProxy is a glibc/.NET binary and this router is musl-based ($GLIBC_LOADER is missing)." >&2
        echo "OpenWrt has no glibc compatibility layer. Run PolarProxy on a workstation and put its address into /mnt/lab/proxy_host (see README)." >&2
        exit 1
    fi
}

install_polarproxy_binary() {
    mkdir -p "$INSTALL_DIR"
    wget -O "$ARCHIVE_PATH" "$DOWNLOAD_URL"
    tar -xzf "$ARCHIVE_PATH" -C "$INSTALL_DIR"
    rm -f "$ARCHIVE_PATH"
    chmod +x "$INSTALL_DIR/PolarProxy"
}

require_glibc_loader
install_polarproxy_binary
"$INSTALL_DIR/PolarProxy" --version
