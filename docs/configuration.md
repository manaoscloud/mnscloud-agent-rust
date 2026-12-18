# Rust Agent configuration

The default configuration is `/etc/mnscloud/agent-rust/agent.conf`, one `KEY=VALUE` entry per line.
Blank lines and lines beginning with `#` are ignored. The identity is stored separately at
`/var/lib/mnscloud/agent-rust/identity.json` with mode `0600`; it is written by temporary-file,
`fsync`, and rename.

Supported keys are `api_base`, `ENROLLMENT_TOKEN_FILE`, `enrollment_token`, `proxy` (or `http_proxy`),
`request_timeout_ms`, `heartbeat_interval_ms`, `poll_interval_ms`, and `job_wait_seconds`.
`UPDATE_SOURCE` (case-insensitive key name) defaults to `api` (the R2 API source). For lab and
tests it may be `dir:/absolute/path`; releases are read from `<path>/<version>/` and must contain
the host tarball, `SHA256SUMS`, and `SHA256SUMS.minisig`. `state_dir` and `releases_root` may
override the default state and release paths.
These are the R1a equivalents of the Deno Agent's `agent.api_base`, `agent.request_timeout_ms`,
`agent.poll_interval_ms`, `agent.job_wait_seconds`, and `agent.heartbeat_interval_ms`. Deno keys
that have no R1a behavior (`name`, `hostname`, `host_metrics_enabled`,
`host_metrics_interval_ms`, `eventlog_interval_seconds`, `transfer_timeout_ms`,
`transfer_max_bytes`, module command keys, recording/media roots, and capability overrides) are
intentionally not accepted yet; they will not silently change Rust behavior.
`ENROLLMENT_TOKEN_FILE` defaults to `/var/lib/mnscloud/agent-rust/enrollment-token`; the installer
creates it mode 0600 for the agent user and the agent removes it after successful enrollment.
The legacy inline `enrollment_token` key remains accepted for compatibility but installers never write it.
The `run` command accepts `--config` and `--identity` overrides for tests. Tokens are never logged.
