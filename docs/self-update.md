# Rust Agent self-update

`runtime.update` is exposed as `mnscloud.agent.update`. A release source copies a signed package to
`staging/<version>`, the root helper verifies and activates it, and the agent writes
`pending-update.json` before asking systemd to restart. On the next heartbeat the agent confirms the
version; a helper watchdog rolls back and restarts after 180 seconds without confirmation, writing
`self-update-result.json` with `outcome: rolled_back`. The pending marker is then removed after the
job outcome is reported. API package downloading is deliberately a typed R2 stub; `LocalDirSource`
is used by tests and lab deployments.

## Operator self-update

Run the command as root on the host:

```sh
mnscloud-agent-rust self-update --to 1.2.3
```

Use `--config` to select another configuration file. The command reads `UPDATE_SOURCE`, stages
the version, writes a pending marker with an empty `jobUUID`, asks the root helper to activate the
verified release, and requests an agent restart. It prints one JSON result when scheduling
succeeds. After restart, the confirmation path records `outcome: confirmed` in
`/var/lib/mnscloud/agent-rust/self-update-result.json` without calling API job endpoints. A
non-root invocation is refused.
