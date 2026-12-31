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
