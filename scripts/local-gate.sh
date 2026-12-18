#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT/tests/lib/test-container.sh"
IMAGE='docker.io/library/rust:1.92.0-bookworm@sha256:e90e846de4124376164ddfbaab4b0774c7bdeef5e738866295e5a90a34a307a2'
SMOKE_IMAGE='docker.io/library/centos:7@sha256:be65f488b7764ad3638f236b7b515b3678369a5124c47b8d32916d6487418ea4'
CARGO_DENY_SHA256=f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c
CARGO_DENY_VERSION=0.22.3
CARGO_DENY_URL='https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz'
NAME="mnscloud-agent-rust-gate-$$"
SMOKE="mnscloud-agent-rust-smoke-$$"
cleanup() { test_container_rm "$NAME" "$SMOKE"; }
trap cleanup EXIT

if ! command -v docker >/dev/null 2>&1; then echo 'FAIL: docker is unavailable'; exit 1; fi
echo 'Running Rust gate in one pinned container.'
container_args=(-v "$ROOT:/work" -w /work)
if [[ -d "$ROOT/target" ]]; then
  mkdir -p "$ROOT/target/cargo-home"
  container_args+=(-v "$ROOT/target/cargo-home:/usr/local/cargo/registry")
fi
test_container_run "$NAME" "${container_args[@]}" "$IMAGE" sleep 1200 >/dev/null
run() { docker exec "$NAME" env CARGO_DENY_SHA256="$CARGO_DENY_SHA256" CARGO_DENY_VERSION="$CARGO_DENY_VERSION" CARGO_DENY_URL="$CARGO_DENY_URL" bash -c "$1"; }
run 'set -euo pipefail
cargo fmt --all
if [[ -f Cargo.lock ]]; then cargo update --workspace; else cargo generate-lockfile; fi
rustup target add x86_64-unknown-linux-musl
apt-get update -qq
apt-get install -y -qq curl musl-tools
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
if [[ "$CARGO_DENY_SHA256" == REPLACE_ME ]]; then
  echo "FAIL: set CARGO_DENY_SHA256 in scripts/local-gate.sh before running the gate" >&2
  exit 1
fi
tools_dir=/work/target/tools
archive="$tools_dir/cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl.tar.gz"
binary="$tools_dir/cargo-deny"
mkdir -p "$tools_dir"
if [[ ! -f "$archive" ]]; then
  curl --fail --location --retry 3 --output "$archive" "$CARGO_DENY_URL"
fi
printf '%s  %s\n' "$CARGO_DENY_SHA256" "$archive" | sha256sum --check --strict
if [[ ! -x "$binary" ]]; then
  tar --extract --gzip --file "$archive" --strip-components=1 --directory "$tools_dir" "cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl/cargo-deny"
  chmod 0755 "$binary"
fi
"$binary" check
cargo build --locked --release --target x86_64-unknown-linux-musl'
test_container_run "$SMOKE" -v "$ROOT:/work:ro" "$SMOKE_IMAGE" /work/target/x86_64-unknown-linux-musl/release/mnscloud-agent-rust version >/dev/null
smoke_status=$(docker wait "$SMOKE")
smoke_json=$(docker logs "$SMOKE")
printf '%s\n' "$smoke_json"
[[ "$smoke_status" == 0 ]]
printf '%s\n' "$smoke_json" | python3 -c 'import json, sys; value = json.load(sys.stdin); assert value.get("implementation") == "rust"'
echo 'PASS: format, clippy, tests, musl build, and CentOS 7 version smoke test'
