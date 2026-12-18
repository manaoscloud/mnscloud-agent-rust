#!/usr/bin/env bash
# Disposable test containers and time limits for local test scripts.
if [[ -z "${MNSCLOUD_TEST_LIMITED:-}" ]] && command -v timeout >/dev/null 2>&1; then
  export MNSCLOUD_TEST_LIMITED=1
  rc=0
  timeout -k 30s "${MNSCLOUD_TEST_TIME_LIMIT:-120m}" bash "$0" "$@" || rc=$?
  [[ "$rc" -eq 124 ]] && printf 'TIMEOUT %s: %s\n' "${MNSCLOUD_TEST_TIME_LIMIT:-120m}" "$0" >&2
  exit "$rc"
fi
export MNSCLOUD_TEST_LIMITED=1 MNSCLOUD_TEST_OWNER_PID="${MNSCLOUD_TEST_OWNER_PID:-$$}"

test_container_labels() {
  local owner="$MNSCLOUD_TEST_OWNER_PID" start='' boot=''
  start="$(awk '{sub(/.*\) /, ""); print $20}' "/proc/$owner/stat" 2>/dev/null || true)"
  boot="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
  printf '%s\n' --label mnscloud.test=1 --label mnscloud.repo=mnscloud-agent-rust \
    --label "mnscloud.task=${MNSCLOUD_TASK_SLUG:-unknown}" --label "mnscloud.owner-pid=$owner" \
    --label "mnscloud.owner-start=$start" --label "mnscloud.owner-boot=$boot" \
    --label "mnscloud.expires=$(($(date +%s) + $(test_container_ttl)))"
}

test_container_ttl() {
  local limit="${MNSCLOUD_TEST_TIME_LIMIT:-120m}" n
  [[ -n "${MNSCLOUD_TEST_CONTAINER_TTL:-}" ]] && {
    echo "$MNSCLOUD_TEST_CONTAINER_TTL"
    return
  }
  n="${limit%[smh]}"
  case "$limit" in
    *h) n=$((n * 3600)) ;;
    *m) n=$((n * 60)) ;;
  esac
  echo $((n + 1800))
}

test_container_run() {
  local name="$1" labels=()
  shift
  mapfile -t labels < <(test_container_labels)
  docker run -d --name "$name" "${labels[@]}" "$@"
}

test_container_rm() { docker rm -fv "$@" >/dev/null 2>&1 || true; }
