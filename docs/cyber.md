# Cyber Security inventory

The Linux Agent implements the Cyber Security Essential software inventory as a read-only,
unprivileged background lane. It reports `/etc/os-release`, the kernel release and architecture,
the detected package database (dpkg, rpm, or apk), installed packages, listening TCP/UDP sockets
from `ss`, and whether a reboot is pending. Linux hotfixes are an empty list. It never reads users,
file contents, or process arguments.

Package records use the Deno Agent's canonical fields and ordering. The inventory is sorted and
deduplicated before hashing; the hash is SHA-256 of the canonical JSON core (`os`,
`packageManager`, `packages`, `hotfixes`, `ports`, `rebootRequired`). Packages are capped at 20,000,
ports at 2,000, and hotfixes at 2,000. A capped result sets `truncated`; a serialized payload must
remain below 4 MiB (with the same safety margin used by the reference Agent).

Each fixed-argument command has a 120-second timeout, cleared environment, `LANG=C`, a fixed system
`PATH`, and bounded output. A collection has a ten-minute deadline. No root helper operation is
needed: all Linux inventory inputs are readable by the unprivileged Agent or obtained from fixed
commands (`dpkg-query`, `rpm`, `needs-restarting`, `ss`, and `uname`).

The heartbeat advertises the cached hash and collection time. The API response controls whether
inventory is enabled and whether the cached full payload is requested. Collection runs in a
background task, initially after a random delay of up to ten minutes, then every 24 hours plus up to
one hour of jitter. Changes to the dpkg/rpm/apk database trigger a settled, minimum-spaced refresh.
Uploads to `POST /api/v1/agent/inventory` are at least five minutes apart. Shadow mode omits the
capability entirely and never collects or uploads inventory.

## Patch apply, simulation and reboot

## Security posture and ClamAV

## Network device collection

The Linux Agent advertises `cyber.security.network-device.v1` on Linux when it is not in shadow
mode. The leased command is `cyber.security.network-device.collect`; its lease payload is `{}`.
For each job the Agent fetches the one-time material from the platform and performs a fixed,
read-only SNMP GET of the system group and the supported vendor version/model objects. It never
walks the device and never sends SNMP SET. Results contain `networkDevice`, `deviceUUID`, the four
system fields, normalized `vendor`, `model`, `version`, `uptimeSeconds`, and `durationMs`.

SNMP v2c and SNMP v3 USM are supported. v3 accepts SHA or SHA-256 authentication and AES-128
privacy (or no privacy), with RFC 3414 localized keys and the RFC 3826 AES-CFB salt/IV. Requests
use IPv4 or IPv6 UDP, a three-second timeout, and two attempts. This collector is unprivileged;
it does not use the root helper and does not require a privileged source port.

The address must be a unicast IP address and the port must be 1–65535. Community strings,
usernames, passwords, localized keys, and privacy salts are held only in memory. Secret values are
zeroized where owned by the collector, redacted from `Debug`, excluded from results, and never
written to logs or files. Material validation errors and SNMP failures are returned with
`CYBER_NETWORK_DEVICE_FAILED`; non-collector material-fetch failures are prefixed with
`Network device collection failed:` and capped at 500 characters by the job runner.

## Cyber security status and installation

### Profile apply

`cyber.security.profile.apply` uses the Deno profile contract. It clamps `timeoutMs` to
120,000–1,800,000 ms, normalizes `mode`, `level`, and decision duration, filters service and
collection names, writes only MNSCloud-owned CrowdSec policy/acquisition files, installs the
selected collections, reloads CrowdSec (falling back to restart), and converges only decisions
with origin `cscli` and scenario `mnscloud-list`. `bouncerEnabled: false` leaves the host in
monitor mode and skips blocklist enforcement; it never changes firewall rules.

The completion includes `profileName`, `mode`, `level`, `decisionDuration`, `bouncerEnabled`,
selected `services`, `installedCollections`, `policyArtifacts`, `acquisitions`, `lists`, and
bounded `steps`, alongside the normal status fields. Allowlist and trusted-network entries are
validated as IPv4/IPv6 addresses or CIDRs. Blocklist entries are refreshed with their requested
expiry and stale MNSCloud-owned decisions are removed; CrowdSec-generated or manually-created
decisions are untouched.

Managed paths are `/etc/crowdsec/parsers/s02-enrich/mnscloud-whitelist.yaml`,
`/etc/crowdsec/profiles.yaml.local`, the MNSCloud strict/SIP parser files, and
`/etc/crowdsec/acquis.d/mnscloud-profile.yaml`. The root helper atomically writes/removes these
files with root ownership and mode `0644`; API keys and credential-file contents are never part of
the result or diagnostics.

The Linux cyber handler also accepts `cyber.security.status` with `{}` and
`cyber.security.install`. Status returns the Deno-compatible hostname, private IP, OS and kernel
fields, `nftables` firewall state, CrowdSec and firewall-bouncer states, the derived
`protectionStatus`, bounded CrowdSec alerts and decisions, and fixed-path binary availability.

Install accepts `timeoutMs` (clamped to 120,000–1,800,000 ms; the default is 900,000) and a
validated `collections` array. The default collections are `crowdsecurity/linux` and
`crowdsecurity/sshd`; collection names use the Deno allowlist regex and are deduplicated by the
caller. Automatic installation is refused unless `/etc/os-release` identifies Debian 12/13,
Ubuntu 22.04/24.04 LTS, RHEL 9/10, Rocky Linux 9/10, or AlmaLinux 9/10. CentOS 7 and Issabel
therefore receive the Deno-compatible unsupported-distribution error.

Package installation, repository key setup, nftables ruleset reads, systemd enable/start, CrowdSec
configuration validation, and `cscli` event queries run through the root helper's typed operations.
The Agent never accepts a command, repository URL, package name, unit name, API key, bouncer key,
or credential-file path from the job. It does not add firewall rules; enabling the packaged
`nftables` service is the only firewall action in this lane.

The Linux cyber lane advertises `cyber.security.posture.v1`. The platform submits
`cyber.security.posture.collect` with `{}`, or `cyber.security.antivirus.run` with `action` set
to `update`, `quick_scan`, `full_scan`, or `install`.

Results contain `posture: 1`, `platform: "linux"`, the fixed 21-check baseline, ClamAV state,
bounded threats, an optional action result, and `durationMs`. Evidence is clipped; password hashes
and secret file contents never leave the host. Ordinary files and `/proc/sys` are read-only;
shadow facts are reduced by the root helper to empty-account names and file metadata.

ClamAV uses the Deno thresholds of 1,900,000 kB total and 1,200,000 kB available memory. Quick
scans use fixed roots (`/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/root`, `/var/www`, `/srv`,
`/usr/local/bin`); full scans use `/` with fixed excludes. Commands are typed, low priority,
bounded, and time-limited. Findings are limited to 200.

On Linux, when `apt-get`/`dpkg-query`, `rpm` plus `dnf` or `yum`, or `apk` is present, and the
Agent is not in shadow mode, the heartbeat advertises `cyber.security.patch.v1`,
`cyber.security.patch.simulate.v1`, and `cyber.security.patch.reboot.v1`. The leased
`cyber.security.patch.apply` and `cyber.security.patch.simulate` commands use the Deno payload
contract: UUIDs, package names, KBs, scope, reboot policy, and bounded timeout are validated before
any host command runs. KBs are ignored on Linux.

Apply performs the fixed package-manager update, checks free KiB on `/var` and `/`, repairs a
half-configured dpkg database when necessary, compares installed versions, refreshes the inventory,
and returns the typed `PatchResult`. Simulation is read-only (`apt-get -s`, `dnf`/`yum --assumeno -C`,
or `apk upgrade -s`) and returns parsed upgrade/install/remove plans. Output is tail-bounded. A
reboot is scheduled with the fixed `shutdown -r +2` operation only for `never`, `if_required`, or
`always` policy as appropriate; completion is sent before scheduling it.

The unprivileged Agent never executes a package manager. Upgrade, audit/recovery, simulation, disk
measurement, and delayed reboot requests cross the root helper as typed operations with fixed argv,
cleared environments, deadlines, bounded output, and process-group termination on timeout.
