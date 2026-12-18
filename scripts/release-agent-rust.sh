#!/usr/bin/env bash
set -Eeuo pipefail
version="${1:-$(tr -d '[:space:]' < VERSION)}"
dist="dist"
rm -rf "$dist"
mkdir -p "$dist"
for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
  cargo build --locked --release --target "$target"
  archive="mnscloud-agent-rust-${version}-${target}.tar.gz"
  tar -C "target/${target}/release" -czf "$dist/$archive" mnscloud-agent-rust
done
sha256sum "$dist"/*.tar.gz > "$dist/SHA256SUMS"
keyfile="$(mktemp)"
trap 'rm -f "$keyfile"' EXIT
chmod 600 "$keyfile"
printf '%s' "$AGENT_RUST_MINISIGN_KEY" > "$keyfile"
minisign -S -s "$keyfile" -m "$dist/SHA256SUMS" \
  -t "mnscloud-agent-rust ${version}" -x "$dist/SHA256SUMS.minisig"
cargo install cargo-cyclonedx --version 0.5.7 --locked
cargo cyclonedx --format json --output "$dist/mnscloud-agent-rust-${version}-sbom.json"
