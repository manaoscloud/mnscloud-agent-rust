#!/usr/bin/env bash
set -Eeuo pipefail

if [[ $# -ne 1 || ! -d "$1/diagnostics" ]]; then
  echo "usage: $0 /path/to/mnscloud-agent-checkout" >&2
  exit 2
fi

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source_root=$(cd "$1/diagnostics" && pwd)
commit=$(git -C "$1" rev-parse HEAD)
files=(collector.py dispatcher.sh manage.py db_account.py diagnostic-client.pub)
for file in "${files[@]}"; do
  cp "$source_root/$file" "$root/vendor/mns-diagnostics/$file"
done
{
  printf '# mnscloud-agent commit: %s\n' "$commit"
  (cd "$root/vendor/mns-diagnostics" && sha256sum "${files[@]}")
} > "$root/vendor/mns-diagnostics/SOURCE"
echo 'Update these checked-in Rust constants in crates/agent-rust-helper/src/diagnostics.rs:'
for file in "${files[@]}"; do
  digest=$(awk -v file="$file" '$2 == file { print $1; exit }' "$root/vendor/mns-diagnostics/SOURCE")
  case "$file" in
    collector.py) constant=COLLECTOR ;;
    dispatcher.sh) constant=DISPATCHER ;;
    manage.py) constant=MANAGE ;;
    db_account.py) constant=DB_ACCOUNT ;;
    diagnostic-client.pub) constant=DIAGNOSTIC_CLIENT_PUB ;;
  esac
  printf 'const EXPECTED_%s_SHA256: &str = "%s";\n' "$constant" "$digest"
done
