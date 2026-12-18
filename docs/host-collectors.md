# Host collector parity

The Rust collector is deliberately best-effort: a missing `/proc`, `/sys`, or mount is omitted so a
heartbeat can still be sent. Linux samples use the same field names, byte units, caps, and network
delta rules as the Deno collector.

| Deno field / behavior | Rust source | Status |
| --- | --- | --- |
| `hostMetrics.observedAt` | `agent-rust-host::collect` | identical (UTC ISO timestamp) |
| `cpuUsagePercent` | `/proc/stat`, `parse_linux_cpu`, `cpu_usage` | identical (first sample is null; 0–100) |
| `memoryTotalBytes`, `memoryAvailableBytes` | `/proc/meminfo` | identical (kB converted to bytes) |
| `resources: system:host` / `uptime_seconds` | `/proc/uptime` | identical (floor to seconds) |
| `resources: filesystem:*` | `/proc/mounts` + `nix::sys::statvfs::statvfs` | identical names/values; Rust obtains usage without spawning `df` |
| `resources: network:*` | `/proc/net/dev` + `/sys/class/net` + `parse_network_counters_at` | identical counters, 32-interface cap, warm-up/reset/recreation/disappearance behavior |
| `hostSnapshot.bootTime` | `btime` in `/proc/stat` | identical (UTC ISO; null when unavailable) |
| `hostSnapshot.topProcesses` | `/proc/<pid>/stat`, `process_snapshot` | intentionally different: RSS is available without `ps`, but Linux CPU percentage is null until a future two-sample per-process implementation; ordering and 40-entry bound remain compatible |
| `hostSnapshot.services` | `HostSnapshot.services` | identical: Deno Linux `collectHostMetrics` sends `[]`; the schema's service entries are for platform-specific helpers, not invented systemd state |
| `physicalDisks` | no Linux Deno source field | intentionally absent: Deno Linux sends no physical-disk data |
| private/public address fields | `parse_private_addresses`, `parse_public_ipv6_addresses` | identical parsers; address command integration remains outside this collector |
| resource cap and priority | `resources.truncate(64)` | identical bound; Rust collection order is system, network, filesystem, matching the Linux Deno output |

