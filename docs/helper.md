# Privileged helper

`mnscloud-agent-rust helper` is the only root operation boundary. It listens on
`/run/mnscloud-agent-rust/helper.sock` (the library configuration allows a test socket) with mode
`0660` and group ownership supplied by the service installation. At startup it resolves the
configured `mnscloud-agent` user name and accepts only that UID or UID 0; all other peers are
closed and logged.

The protocol is one length-prefixed JSON request and one response. Requests are capped at 64 KiB,
responses at 1 MiB, and every operation has a bounded timeout. The serde enum is closed and the
request rejects unknown fields. There is no shell or arbitrary command operation.

Operations are `Ping`, signed `ActivateRelease`, `RollbackRelease`, fixed-argv
`RestartAgent`, and allowlisted `UnitStatus`. Activation validates a semver version, checks the
release binary SHA-256 against the signed `SHA256SUMS`, verifies that signature against the
embedded release trust roots passed by the binary, enforces the anti-rollback floor, and atomically
updates `current` through a temporary symlink plus directory fsync. `previous` is written before
the switch and is used by rollback. Unit names are limited to the documented service-name pattern.

The helper trusts only the local Unix socket credentials and release signatures. It does not install
files, create systemd units, or orchestrate self-update; those are R1c responsibilities.
