#!/bin/sh
set -eu

TARGET="aarch64-unknown-linux-musl"
SYSROOT="$(rustc --print sysroot)"
HOST="$(rustc -vV | sed -n 's/^host: //p')"
LLD="$SYSROOT/lib/rustlib/$HOST/bin/rust-lld"

if [ ! -x "$LLD" ]; then
    echo "rust-lld not found at $LLD" >&2
    exit 1
fi

rustup target add "$TARGET" >/dev/null 2>&1 || true

cd "$(dirname "$0")"
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$LLD" \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C link-self-contained=yes" \
    cargo build --release --target "$TARGET"

echo "agent/target/$TARGET/release/paketod"
