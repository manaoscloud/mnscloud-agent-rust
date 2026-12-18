# Lab verification

Each phase that changes install, update or the protocol client is verified on disposable hosts
before it is promoted. Only real signed releases are used: the minisign secret key exists only in
CI, so a lab cannot sign its own packages.

## R1 lab (core, install, self-update)

| Host | Purpose |
| --- | --- |
| Debian 13 container with systemd (privileged, disposable) | `install` of a published release, units, hardening level `full`, enrollment and heartbeat against DEV, self-update and watchdog rollback |
| CentOS 7 container (glibc 2.17, no systemd) | static binary runs, `run` enrolls and heartbeats against DEV |
| Real CentOS 7 host (systemd 219) | partial hardening level; covered by the first customer install (R4) |

Steps on the Debian 13 host:

1. Verify the release: `minisign -V -P <key> -m SHA256SUMS` and `sha256sum -c --ignore-missing`.
2. Create a short-lived enrollment in the DEV test tenant, write the token to a `0600` file, run
   `install`, and check that both units are active and the agent heartbeats.
3. Forced failure: stage the next release with `UPDATE_SOURCE=dir:/path`, block API egress with
   nftables, run `self-update --to <next>`. The new binary cannot heartbeat, so the helper watchdog
   restores the previous release after 180 seconds and records `outcome: rolled_back`.
4. Success: remove the block and repeat `self-update --to <next>`; the agent confirms the version on
   its next heartbeat and the anti-rollback floor moves up.
5. Clean up: delete the DEV agent records, the containers and the lab image.

Lab records are named `TESTE DEV <task-slug> ...` and are removed at the end of the run.
