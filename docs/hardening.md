# Agent hardening

R1 supports `full` and `partial` systemd hardening. The installer refuses `none` (no systemd).
`full` is selected for systemd 232 and newer. `partial` is selected for CentOS 7 systemd 219;
the installer omits directives unavailable there. Netlink is retained because host collectors read
Linux network/address information through `/proc` and netlink-compatible host APIs.

Directive availability used by this release: `ProtectSystem=strict` (systemd 214), `ProtectHome`
(214), `PrivateTmp` (214), `ReadWritePaths` (214), `NoNewPrivileges` (214), `CapabilityBoundingSet`
(214), `RestrictAddressFamilies` (231), `ProtectKernelTunables` (231), `ProtectKernelModules`
(231), `ProtectControlGroups` (231), `LockPersonality` (231), `RestrictRealtime` (231), and
`SystemCallArchitectures` (209). R1's compatibility policy still treats 232 as the full profile so
the generated partial profile remains conservative for vendor backports. `RuntimeDirectory` and
`RuntimeDirectoryMode` are omitted from the partial helper unit because they were introduced after
the CentOS 7 baseline.

The selected level is written to `/etc/mnscloud/agent-rust/hardening` and reported in heartbeat.
The helper additionally uses `ProtectSystem=strict`, writes only its release, root-state, and
runtime-socket paths, reads agent staging read-only, permits only `AF_UNIX`, and has private devices,
kernel namespaces, realtime, personality, and syscall-architecture restrictions. These directives
are filtered using the existing full/partial systemd-version policy.
