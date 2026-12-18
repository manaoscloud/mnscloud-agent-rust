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
4. Downgrade: `self-update --to <older>` is refused by the anti-rollback floor and the current
   release stays active.
5. Success: remove the block and repeat `self-update --to <next>`; the agent confirms the version on
   its next heartbeat and the anti-rollback floor moves up.
6. Clean up: delete the DEV agent records, the containers and the lab image.

The binary verifies the release under the version of the repository `VERSION` file, never the
Cargo package version; the R1 lab found an install failure caused by that mix-up.

Lab records are named `TESTE DEV <task-slug> ...` and are removed at the end of the run.

## R1 findings

The R1 lab found six defects that unit tests had missed; each fix ships with a regression test:

| Defect | Effect |
| --- | --- |
| Release verified under the Cargo package version | every published release failed to install |
| Units executed `/opt/mnscloud/agent-rust/current` instead of the helper's `releases/current` | a fresh install never started |
| API base accepted with a `/api/v1` path | the agent looped on HTTP 404 |
| One failed API call stopped the process | recovery depended on the systemd restart loop |
| Operator `self-update` wrote the pending marker as root | rollback outcomes were never acknowledged and later updates were refused |
| Refused activation kept the pending marker | a downgrade attempt blocked every later update |

Lessons for later phases: run the lab on real signed releases before promotion, check the agent's
journal for silent retries, and test every path that root and the agent user both touch.
