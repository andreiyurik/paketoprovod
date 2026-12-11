#!/bin/sh
set -eu

TARGET="aarch64-unknown-linux-musl"

command -v rustc >/dev/null || { echo "rustc not found" >&2; exit 1; }
SYSROOT="$(rustc --print sysroot)"
HOST="$(rustc -vV | sed -n 's/^host: //p')"
LLD="$SYSROOT/lib/rustlib/$HOST/bin/rust-lld"

if [ ! -x "$LLD" ]; then
    echo "rust-lld not found at $LLD" >&2
    exit 1
fi

if ! rustup target list --installed 2>/dev/null | grep -qx "$TARGET"; then
    rustup target add "$TARGET" || { echo "cannot install target $TARGET" >&2; exit 1; }
fi

cd "$(dirname "$0")"
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$LLD" \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C link-self-contained=yes" \
    cargo build --release --target "$TARGET"

echo "agent/target/$TARGET/release/paketod"
