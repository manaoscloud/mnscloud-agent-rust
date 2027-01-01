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
if gate_output=$(docker exec -i \
  -e "CARGO_DENY_SHA256=$CARGO_DENY_SHA256" \
  -e "CARGO_DENY_VERSION=$CARGO_DENY_VERSION" \
  -e "CARGO_DENY_URL=$CARGO_DENY_URL" \
  "$NAME" \
  bash -s 2>&1 <<'CONTAINER'
set -euo pipefail
rm -f /work/target/x86_64-unknown-linux-musl/release/mnscloud-agent-rust
printf 'GATE STEP OK: stale-binary-removed\n'
cargo fmt --all
cargo fmt --all --check
printf 'GATE STEP OK: fmt\n'
printf 'GATE STEP OK: fmt-check\n'
(
  cd vendor/mns-diagnostics
  sha256sum --check --strict SOURCE
  check_digest() {
    local file=$1 constant=$2 expected actual
    expected=$(awk -v constant="$constant" '
      $0 ~ "^const " constant ":" { in_constant = 1 }
      in_constant && /"[0-9a-f]+"/ {
        match($0, /"[0-9a-f]+"/)
        print substr($0, RSTART + 1, RLENGTH - 2)
        exit
      }
      in_constant && /;/ { exit }
    ' ../../crates/agent-rust-helper/src/diagnostics.rs)
    actual=$(awk -v file="$file" '$2 == file { print $1; exit }' SOURCE)
    [[ -n "$expected" && "$actual" == "$expected" ]] || {
      echo "digest constant mismatch for $file" >&2
      exit 1
    }
  }
  check_digest collector.py EXPECTED_COLLECTOR_SHA256
  check_digest dispatcher.sh EXPECTED_DISPATCHER_SHA256
  check_digest manage.py EXPECTED_MANAGE_SHA256
  check_digest db_account.py EXPECTED_DB_ACCOUNT_SHA256
  check_digest diagnostic-client.pub EXPECTED_DIAGNOSTIC_CLIENT_PUB_SHA256
)
printf 'GATE STEP OK: diagnostics-vendor-hashes\n'
if [[ -f Cargo.lock ]]; then cargo update --workspace; else cargo generate-lockfile; fi
printf 'GATE STEP OK: lockfile\n'
rustup target add x86_64-unknown-linux-musl
printf 'GATE STEP OK: rust-target\n'
apt-get update -qq
apt-get install -y -qq curl musl-tools
printf 'GATE STEP OK: musl-tools\n'
! grep -rn CARGO_PKG_VERSION crates || { echo 'use MNSCLOUD_AGENT_VERSION (VERSION file), not CARGO_PKG_VERSION' >&2; exit 1; }
cargo clippy --locked --workspace --all-targets -- -D warnings
printf 'GATE STEP OK: clippy\n'
cargo test --locked --workspace
printf 'GATE STEP OK: tests\n'
# Mirror the CI step "Tests as an unprivileged user": root-only assumptions must fail here first.
id tester >/dev/null 2>&1 || useradd --create-home tester
chmod -R a+rwX /usr/local/cargo /usr/local/rustup
rm -rf /home/tester/work && mkdir -p /home/tester/work
tar -C /work --exclude=./target -cf - . | tar -C /home/tester/work -xf -
chown -R tester /home/tester/work
su tester -c "cd /home/tester/work && PATH=/usr/local/cargo/bin:\$PATH CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup cargo test --locked --workspace"
rm -rf /home/tester/work
printf 'GATE STEP OK: tests-unprivileged\n'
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
printf 'GATE STEP OK: cargo-deny\n'
cargo build --locked --release --target x86_64-unknown-linux-musl
printf 'GATE STEP OK: musl-build\n'
CONTAINER
); then
  gate_status=0
else
  gate_status=$?
fi
printf '%s\n' "$gate_output"
if [[ "$gate_status" -ne 0 ]]; then
  exit "$gate_status"
fi
if ! grep -Fqx 'GATE STEP OK: musl-build' <<<"$gate_output"; then
  echo 'FAIL: container gate did not report GATE STEP OK: musl-build' >&2
  exit 1
fi
test_container_run "$SMOKE" -v "$ROOT:/work:ro" "$SMOKE_IMAGE" sh -c 'set -eu; /work/target/x86_64-unknown-linux-musl/release/mnscloud-agent-rust version; /work/target/x86_64-unknown-linux-musl/release/mnscloud-agent-rust install --help >/dev/null; d=$(mktemp -d); : > "$d/tar"; : > "$d/sums"; : > "$d/sig"; printf token > "$d/token"; set +e; /work/target/x86_64-unknown-linux-musl/release/mnscloud-agent-rust install --tarball "$d/tar" --sums "$d/sums" --signature "$d/sig" --api-base https://example.invalid --enrollment-token-file "$d/token" --dry-run; status=$?; set -e; [ "$status" -eq 3 ]' >/dev/null
smoke_status=$(docker wait "$SMOKE")
smoke_json=$(docker logs "$SMOKE")
printf '%s\n' "$smoke_json"
[[ "$smoke_status" == 0 ]]
printf '%s\n' "$smoke_json" | head -n 1 | python3 -c 'import json, sys; value = json.load(sys.stdin); assert value.get("implementation") == "rust"'
echo 'PASS: format, clippy, tests, musl build, and CentOS 7 installer smoke test'
