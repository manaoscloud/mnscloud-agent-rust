# AGENTS.md

<!-- mnscloud-agents-header v1 -->

> The MNSCloud workspace rules apply first. Work on the task branch in the assigned worktree, use
> pull requests, never push to `main`, never write secrets, and use the repository gate before handoff.

## Scope

This repository owns the Linux MNSCloud Agent Rust runtime. It is a new implementation alongside the
read-only Deno Agent reference and must preserve protocol and capability parity through
`contracts/agent-protocol/v1`.

## Program rules

- One active Agent runs on a host. Shadow mode, when introduced, never leases jobs.
- The main Agent is unprivileged. Privileged work goes through a root helper with typed operations,
  peer checks, bounded request/output framing, and no free command execution.
- The Agent speaks protocol v1 and preserves existing capability identifiers, payloads, and results.
- Linux artifacts are static musl builds for x86_64 and aarch64, use mimalloc on musl, and are
  minisign-signed for release distribution. Trusted public keys are embedded with rotation support.
- R0 does not create `contracts/`; that directory is delivered by the contract workstream.

## Local gate

Run `scripts/local-gate.sh`. It runs formatting, clippy, tests, and the x86_64 musl portability smoke
test in one pinned container and removes its containers on exit.
