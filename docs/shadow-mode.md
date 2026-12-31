# Shadow Agent lab mode

Shadow mode is a development-only identity used to observe enrollment, heartbeats, host metrics and
capability declaration without competing for jobs. Configure a separate identity and set:

```ini
environment=dev
shadow_mode=true
api_base=https://dev1.publichost.cloud
# Optional: defaults to /var/lib/mnscloud/agent-rust-shadow/identity.json and
# /var/lib/mnscloud/agent-rust-shadow for state.
```

The operator must enroll this as a new Agent and set `shadowOfUUID` on that Agent through the
platform administrator/API before relying on shadow behavior. The API refuses leases for Agents
with `shadowOfUUID`; the Rust Agent also structurally never starts its lease loop in shadow mode.
Shadow identity files have a local marker and cannot reuse the production Rust or Deno identity
paths.

The Agent rejects shadow mode unless `environment` is exactly `dev` and the API host is in its compiled
development allowlist. It exits with a clear configuration error for production URLs or missing
environment configuration. A shadow Agent never calls `/agent/jobs/lease`, and it does not start
journald shipping, so a lab shadow cannot duplicate the main Agent's log stream.
