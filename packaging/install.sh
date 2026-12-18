#!/bin/sh
set -eu
if [ "$#" -eq 0 ]; then set -- --help; fi
exec "${MNSCLOUD_AGENT_BINARY:-mnscloud-agent-rust}" install "$@"
