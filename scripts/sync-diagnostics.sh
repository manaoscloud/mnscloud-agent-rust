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
