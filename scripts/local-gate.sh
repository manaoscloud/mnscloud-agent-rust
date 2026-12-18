#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT/tests/lib/test-container.sh"
IMAGE='docker.io/library/rust:1.92.0-bookworm@sha256:e90e846de4124376164ddfbaab4b0774c7bdeef5e738866295e5a90a34a307a2'
SMOKE_IMAGE='docker.io/library/centos:7@sha256:be65f488b7764ad3638f236b7b515b3678369a5124c47b8d32916d6487418ea4'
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
run() { docker exec "$NAME" bash -c "$1"; }
run 'set -euo pipefail
cargo fmt --all
if [[ -f Cargo.lock ]]; then cargo update --workspace; else cargo generate-lockfile; fi
rustup target add x86_64-unknown-linux-musl
apt-get update -qq
apt-get install -y -qq musl-tools
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --target x86_64-unknown-linux-musl'
test_container_run "$SMOKE" -v "$ROOT:/work:ro" "$SMOKE_IMAGE" /work/target/x86_64-unknown-linux-musl/release/mnscloud-agent-rust version >/dev/null
smoke_status=$(docker wait "$SMOKE")
smoke_json=$(docker logs "$SMOKE")
printf '%s\n' "$smoke_json"
[[ "$smoke_status" == 0 ]]
printf '%s\n' "$smoke_json" | python3 -c 'import json, sys; value = json.load(sys.stdin); assert value.get("implementation") == "rust"'
echo 'PASS: format, clippy, tests, musl build, and CentOS 7 version smoke test'
