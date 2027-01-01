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
allowlisted `UnitStatus`, typed `Service` actions (`enable`, `enable_now`, `start`, `stop`,
`restart`, `reload`, `status`), and typed `Package` install/check actions. The standalone service
operation accepts only `nftables.service`, `crowdsec.service`, and
`crowdsec-firewall-bouncer.service`, the fixed set managed by the Deno `cyber.security` flow;
legacy `UnitStatus` accepts only the Rust agent and helper units used by self-update. Service units
and package names are validated before fixed argv vectors are executed. Package family detection
accepts Debian/Ubuntu and RHEL/Rocky/Alma/CentOS/Fedora; CentOS 7 uses `yum` when `dnf` is
unavailable. Service and package subprocesses use the configured operation timeout, their own
process group, and concurrent stdout/stderr drains. Each stream retains at most 256 KiB, for a
512 KiB aggregate output budget below the 1 MiB response frame limit. Package children receive a
minimal fixed environment with `DEBIAN_FRONTEND=noninteractive`.

Cyber patch operations are represented by `CyberSecurity{action, backend, scope, packages,
timeoutSeconds}`. The fixed action set is `upgrade`, `simulate`, `audit`, `configure_recover`,
`versions`, `free_disk`, and `schedule_reboot`; there is no shell or caller-supplied executable.
Package names are checked against the strict Linux package-name allowlist. Debian uses the fixed
apt/dpkg vectors with noninteractive configuration and no binary cache for simulation; RPM uses
dnf, falling back to yum for CentOS 7; Alpine uses apk. `schedule_reboot` is always the fixed
`shutdown -r +2 MNSCloud: reboot after security updates` command. These operations use the same
bounded runner, cleared environment, output tail cap, deadline, and process-group kill as the
existing helper package lane.

Filesystem lifecycle operations are confined to the `files` root in the helper itself, so direct
socket requests cannot inspect or delete under the recording roots. Delete uses a same-parent hidden
quarantine name: after hashing and checking the target, the helper atomically renames the entry,
re-opens and re-checks its device/inode identity, and only then unlinks the quarantine entry. A
mismatch or cleanup failure is renamed back and rejected. The quarantine name is random; only root or
the directory owner can write the recording directories. The remaining replace-after-verify race on
that random quarantine name is an accepted residual risk, and the Deno reference has no protection
against it at all.

## Security posture and antivirus operations

## Cyber security status and install operations

Profile apply adds typed helper operations for atomic writes/removals of the exact MNSCloud-owned
CrowdSec paths, fixed-argv decision list/add/delete calls, and `systemctl reload crowdsec.service`
with a bounded restart fallback. Decision values, CIDRs, durations, IDs, reasons, paths, and units
are validated in the helper. `cscli` calls retry with the Deno sequence of 1, 2, 3, 4, 5, 5, 5,
and 5 seconds while the local API becomes ready. Managed file content is size-capped before an
atomic rename and subprocess output is redacted before truncation; no CrowdSec API key or
credential-file content crosses the helper boundary.

The helper exposes typed operations for `nft list ruleset`, CrowdSec service/bouncer state and
bounded `cscli alerts`/`decisions` JSON, fixed Debian/RHEL package installation, pinned CrowdSec
repository setup, allowlisted `systemd enable --now`, and `crowdsec -t` validation. These are not
general command execution: executable paths are trusted fixed paths, argv is constructed by the
helper, output is bounded, and each request has a deadline. Package and collection validation is
performed before a privileged operation is sent.

The repository setup uses the official packagecloud CrowdSec repository and checks the primary key
fingerprint against the three keys accepted by the Deno Agent before installing the keyring. API
keys, bouncer keys, and credential files are never logged or serialized in a helper response.

`CyberSecurityPostureFacts` reads `/etc/shadow` in the helper and returns only empty-password
account names plus shadow mode and uid. Hashes and file contents are never serialized.
`CyberSecurityAntivirus{action, backend}` accepts only the fixed update, quick-scan, full-scan,
and install actions and builds fixed ClamAV/package-manager argv vectors. Scan commands use
`nice -n 19` and `ionice -c 3` when available, with bounded output and deadlines.

## Residual risks

The DNS product updater has a dedicated one-hour deadline to match the Deno runtime. Its script is
opened with `O_NOFOLLOW`, validated by file descriptor, and executed through `/proc/self/fd/<n>`;
all parent directories are opened without following symlinks and must be root-owned and not
group/other-writable. If `/proc` is unavailable or has an unusual mount policy, execution fails
closed rather than falling back to the pathname.

Blocking reads on regular local files inside `spawn_blocking` cannot be cancelled. Inputs are
opened with `O_NONBLOCK|O_NOFOLLOW`, checked as regular files, and size-capped; the remaining
residual risk is a hung local filesystem.
Four connections are admitted; state-changing operations are serialized.

### Residual risk: descendants that leave the process group

Service and package commands run in their own process group, and the helper kills that group when the
leader exits or the request deadline passes. A descendant that calls `setsid()` or double-forks leaves
the group and is not killed. This is accepted: the commands are fixed (`systemctl`, `apt-get`, `dnf`,
`yum`, `dpkg-query`, `rpm`) and act only on allowlisted units and validated package names, and package
maintainer scripts already run as root by design, so group containment is not a security boundary.
Services a package starts are created by systemd, not as children of the command. Per-request cgroup
containment (for example a transient systemd scope per command) is a possible later hardening.
