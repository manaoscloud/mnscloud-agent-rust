# Rust Agent self-update

`runtime.update` is exposed as `mnscloud.agent.update`. A release source copies a signed package to
`staging/<version>`, the root helper verifies and activates it, and the agent writes
`pending-update.json` before asking systemd to restart. On the next heartbeat the agent confirms the
version; a helper watchdog rolls back and restarts after 180 seconds without confirmation, writing
`self-update-result.json` with `outcome: rolled_back`. The pending marker is then removed after the
job outcome is reported. API package downloading is deliberately a typed R2 stub; `LocalDirSource`
is used by tests and lab deployments.
