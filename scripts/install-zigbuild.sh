#!/usr/bin/env bash
# Installs the pinned musl cross toolchain for aarch64 (zig + cargo-zigbuild). The Debian/Ubuntu
# gcc-aarch64-linux-gnu cross compiler uses glibc headers, which leaves glibc-only symbols
# (__isoc23_strtol, __memcpy_chk) in C dependencies such as mimalloc and breaks the static musl link.
set -euo pipefail
ZIG_VERSION=0.13.0
ZIG_SHA256=d45312e61ebcc48032b77bc4cf7fd6915c11fa16e4aad116b66c9468211230ea
ZIGBUILD_VERSION=0.20.1
dest="${ZIG_HOME:-$HOME/.local/zig-$ZIG_VERSION}"
archive="$(mktemp)"
trap 'rm -f "$archive"' EXIT
curl -fsSL "https://ziglang.org/download/$ZIG_VERSION/zig-linux-x86_64-$ZIG_VERSION.tar.xz" -o "$archive"
echo "$ZIG_SHA256  $archive" | sha256sum -c -
mkdir -p "$dest"
tar -xJf "$archive" -C "$dest" --strip-components=1
cargo install --locked cargo-zigbuild --version "$ZIGBUILD_VERSION"
if [[ -n "${GITHUB_PATH:-}" ]]; then echo "$dest" >> "$GITHUB_PATH"; fi
echo "zig $ZIG_VERSION installed in $dest"
