#!/usr/bin/env bash
set -Eeuo pipefail

VERSION="${1:-}"
ASSETS_DIR="${2:-}"
if [[ -z "$VERSION" || -z "$ASSETS_DIR" ]]; then
  printf 'Usage: %s <version> <assets-dir>\n' "$0" >&2
  exit 2
fi
[[ -n "${MNSCLOUD_RELEASE_SYNC_URL:-}" ]] || { printf '[mnscloud-agent-rust] ERROR release-cache-misconfigured: MNSCLOUD_RELEASE_SYNC_URL is required\n' >&2; exit 2; }
[[ -n "${MNSCLOUD_RELEASE_SYNC_TOKEN:-}" ]] || { printf '[mnscloud-agent-rust] ERROR release-cache-misconfigured: MNSCLOUD_RELEASE_SYNC_TOKEN is required\n' >&2; exit 2; }

base_url="${MNSCLOUD_RELEASE_SYNC_URL%/}"
api_base="$base_url"
[[ "$api_base" == */api/v1 ]] || api_base="${api_base}/api/v1"
tmp_dir="$(mktemp -d)"
cleanup() { rm -rf -- "$tmp_dir"; }
trap cleanup EXIT
umask 077
curl_config="$tmp_dir/curl.config"
printf 'header = "Authorization: Bearer %s"\n' "$MNSCLOUD_RELEASE_SYNC_TOKEN" > "$curl_config"

python3 - "$VERSION" "$ASSETS_DIR" "$tmp_dir" <<'PY'
import base64, hashlib, json, pathlib, sys
version, assets_dir, tmp_dir = sys.argv[1:]
root = pathlib.Path(assets_dir)
files = [(f"mnscloud-agent-rust-{version}-x86_64-unknown-linux-musl.tar.gz", "application/gzip"), (f"mnscloud-agent-rust-{version}-aarch64-unknown-linux-musl.tar.gz", "application/gzip"), ("SHA256SUMS", "text/plain"), ("SHA256SUMS.minisig", "application/octet-stream")]
for name, content_type in files:
    path = root / name
    if not path.is_file(): raise SystemExit(f"missing release asset: {path}")
    data = path.read_bytes()
    payload = {"product":"mnscloud-agent-rust", "version":version, "fileName":name, "contentBase64":base64.b64encode(data).decode(), "sha256":hashlib.sha256(data).hexdigest(), "contentType":content_type}
    (pathlib.Path(tmp_dir) / f"{name}.json").write_text(json.dumps(payload), encoding="utf-8")
PY

check_response() {
  python3 - "$1" "$2" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding='utf-8'))
expected = sys.argv[2]
data = value.get('data') if isinstance(value, dict) else None
actual = (data or {}).get('sha256') if isinstance(data, dict) else None
actual = actual or (value.get('sha256') if isinstance(value, dict) else None)
if not actual: raise SystemExit('API response did not include sha256')
if actual.lower() != expected.lower(): raise SystemExit(f'API sha256 mismatch: {actual} != {expected}')
PY
}
for payload in "$tmp_dir"/*.json; do
  expected="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sha256"])' "$payload")"
  response="$tmp_dir/response.json"
  curl --fail-with-body --silent --show-error --connect-timeout 10 --max-time 120 --retry 4 --retry-all-errors --retry-delay 5 --retry-max-time 150 --config "$curl_config" -H 'Content-Type: application/json' -X POST --data-binary "@$payload" "$api_base/runtime/releases/artifacts" > "$response"
  check_response "$response" "$expected"
done

build_ref="$(git rev-list -n 1 "v$VERSION")"
python3 - "$VERSION" "$build_ref" "$tmp_dir/publish.json" <<'PY'
import datetime, json, sys
version, build_ref, path = sys.argv[1:]
now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
json.dump({"product":"mnscloud-agent-rust", "channel":"stable", "version":version, "ref":"v"+version, "buildRef":build_ref[:12], "buildDate":now, "releasedAt":now, "notes":f"Published Rust Agent release v{version}."}, open(path, 'w'))
PY
curl --fail-with-body --silent --show-error --connect-timeout 10 --max-time 30 --retry 4 --retry-all-errors --retry-delay 5 --retry-max-time 150 --config "$curl_config" -H 'Content-Type: application/json' -X POST --data-binary "@$tmp_dir/publish.json" "$api_base/runtime/releases/publish"
printf '[mnscloud-agent-rust] release cache synchronized: %s\n' "$VERSION"
