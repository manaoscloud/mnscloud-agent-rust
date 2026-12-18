# Privileged helper

`mnscloud-agent-rust helper` is the only root operation boundary. It listens on
`/run/mnscloud-agent-rust/helper.sock`. The socket parent is created as
`root:<mnscloud-agent-primary-group>` mode `0750`; the socket is
`root:<mnscloud-agent-primary-group>` mode `0660`. Only uid 0 or the configured
agent uid is accepted, using Unix peer credentials.

The protocol is one length-prefixed JSON request and one response per connection.
Requests are capped at 64 KiB, responses at 1 MiB, and a complete request must
arrive within five seconds (configurable for tests). Operations also have bounded
execution timeouts. There is no shell or arbitrary command operation.

The root-only state directory is `/var/lib/mnscloud/agent-rust-helper`, mode `0700`, owned by
`root:root`; `serve` creates it if missing and refuses symlinks, unsafe modes, or other ownership.
It contains the anti-rollback floor, watchdog, and self-update outcome. The agent cannot modify or
read those files; it uses `PeekUpdateOutcome` followed by version-checked
`AckUpdateOutcome` over the socket.

## Activation

The unprivileged agent owns `state_dir/staging/<version>/` and places the release
tarball, `SHA256SUMS`, and `SHA256SUMS.minisig` there. `ActivateRelease` validates
the requested semver, then reads all three files into memory once: 64 MiB for the
tarball, 64 KiB for the sums, and 4 KiB for the signature. It verifies the sums
signature against a configured trusted key and requires the trusted comment to be
exactly `mnscloud-agent-rust <version>`.

The signed sums must contain the helper's compile-target tarball name. The helper
hashes those same in-memory tarball bytes, then extracts exactly one regular file
named `mnscloud-agent-rust`; links, directories, absolute paths, `..` components,
extra members, and files over 64 MiB are rejected. The binary is written root-owned
mode `0755` in `<releases_root>/<version>.tmp-<pid>`, fsynced, and atomically
renamed to the version directory. An existing version is reused only when its
binary bytes match. The signed sums and signature are copied beside the binary for
audit.

The single-read design is intentional: signature verification, hashing, and
extraction all use the same bytes, preventing a staging replacement from creating
a time-of-check/time-of-use mismatch.

The staging version directory is opened with `O_DIRECTORY|O_NOFOLLOW`; members are opened relative
to it with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, checked with `fstat` as regular files, and
read with a cap+1 bound. FIFOs, symlinks, directories, and oversize members are rejected quickly.

After installation, root-state `min-version` is atomically written as the installed version with
mode 0600. This is the initial floor: nothing older than the first install can be activated.
On each confirmation, the floor becomes `max(floor, previous)`, allowing one step back while
never moving the floor backwards. Malformed floors fail closed with `InvalidVersion`, and versions below the floor are refused. An absent floor means no
floor until first confirmation. `ConfirmUpdate{v}` advances it to the maximum of its current value
and the previous release, allowing exactly that one rollback step.

## Error codes

`InvalidRequest` is malformed or oversized framing/JSON; `Unauthorized` is a
rejected peer uid; `InvalidVersion` covers malformed versions and anti-rollback
violations; `InvalidUnit` covers a non-allowlisted unit; `VerificationFailed`
covers signature, trusted-comment, archive, and hash failures; `NotFound` covers
missing staging inputs; `RollbackUnavailable` means no usable `previous` target;
`OperationFailed` covers filesystem/systemd failures; and `Timeout` means an
operation exceeded its execution timeout.

Operations are `Ping` (with `updateInProgress`), signed `ActivateRelease`, `RollbackRelease`,
fixed-argv `RestartAgent`, `ConfirmUpdate`, `PeekUpdateOutcome`, `AckUpdateOutcome`, and
allowlisted `UnitStatus`.

## Residual risks

Blocking reads on regular local files inside `spawn_blocking` cannot be cancelled. Inputs are
opened with `O_NONBLOCK|O_NOFOLLOW`, checked as regular files, and size-capped; the remaining
residual risk is a hung local filesystem.
Four connections are admitted; state-changing operations are serialized.
