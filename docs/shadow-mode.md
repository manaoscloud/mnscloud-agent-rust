# Shadow Agent lab mode

Shadow mode is a development-only identity used to observe enrollment, heartbeats, host metrics and
capability declaration without competing for jobs. Configure a separate identity and set:

```ini
environment=dev
shadow_mode=true
api_base=https://dev1.publichost.cloud
```

The Agent rejects shadow mode unless `environment` is exactly `dev` and the API host is in its compiled
development allowlist. It exits with a clear configuration error for production URLs or missing
environment configuration. A shadow Agent never calls `/agent/jobs/lease`, and it does not start
journald shipping, so a lab shadow cannot duplicate the main Agent's log stream.
