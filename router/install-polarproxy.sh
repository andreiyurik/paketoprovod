set -eu

INSTALL_DIR="/mnt/lab/bin"
ARCHIVE_PATH="/tmp/polarproxy-arm64.tar.gz"
DOWNLOAD_URL="https://www.netresec.com/?download=PolarProxy_linux-arm64"

install_polarproxy_binary() {
    mkdir -p "$INSTALL_DIR"
    wget -O "$ARCHIVE_PATH" "$DOWNLOAD_URL"
    tar -xzf "$ARCHIVE_PATH" -C "$INSTALL_DIR"
    rm -f "$ARCHIVE_PATH"
    chmod +x "$INSTALL_DIR/PolarProxy"
}

install_polarproxy_binary
"$INSTALL_DIR/PolarProxy" --version || true
