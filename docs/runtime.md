# Runtime framework (R5.1)

## Managed runtime reconciliation (R5.3)

`mnscloud.runtime.reconcile.v1` handles the `runtime.reconcile` job through the closed registry
of `mnscloud-webapps`, `mnscloud-nginx`, `mnscloud-workers`, `mnscloud-api`, and `mnscloud-db`.
Only `inspect`, `plan`, and `apply` are accepted. `plan` requires non-empty simple string desired
fields; `apply` requires the 64-character digest returned by the approved plan. The capability is
advertised only when Python 3, at least one registered checkout (`.git` directory or worktree
file), and its fixed environment file are present.

The unprivileged handler sends only the typed request to the root helper. The helper validates the
canonical Git origin, fetches the exact tag without force-updating it, creates or verifies a clean
detached release worktree, and opens the release-owned
`scripts/reconcile-runtime-config.py` adapter without following symlinks. Desired and result files
live in a root-only 0700 temporary directory; desired files are created with exclusive 0600 flags.
The adapter runs only as verified `/usr/bin/python3` with discrete fixed arguments, bounded output,
and a 15-minute timeout. The fixed absolute interpreter path is intentional: capability detection
uses the same path so the advertised capability exactly matches root-helper execution and cannot
be changed by `PATH`. The result is read as bounded JSON and the temporary directory is removed.

`agent-rust-handlers-runtime` owns the closed R5 update registry, typed `runtime.update`
models, semver and webapp pin validation, disk-guard primitives, and the OpenVault heartbeat
collector. The registry contains the 13 executable lanes (`agent`, `api`, `app`, `nginx`,
`rabbitmq`, `workers`, `authentication`, `logs`, `dns`, `access-gateway`, `isp-edge`, `webapps`,
and `openvault`) plus the seven catalog aliases backed by `webapps`.

The root helper accepts only typed `ProductUpdate` and `LogsRefresh` operations. Product scripts,
checkout paths, environment files, arguments, timeouts, output bounds, and the logs unit are fixed
in the helper/runtime registry; job input cannot provide a command, path, shell fragment, or
environment path. `runtime.update` is intentionally not registered as a new leased handler in
R5.1; R5.2 adds the execution handler and result reporting.

Verified schema and runtime scripts are still executed by their explicit paths. This is an accepted
residual risk: every ancestor directory is checked root-owned, non-writable by group/other, and
symlink-free, so only root could swap the file after validation.

The collector reads `/etc/mnscloud/openvault.env`, performs a five-second HTTPS seal-status read,
and reports `unsealed`, `sealed`, `uninitialized`, or `unreachable`, with seal type and certificate
expiry when available. An absent or invalid configuration reports no heartbeat field.

Private DNS and ISP Edge releases are downloaded by the unprivileged Agent from
`/agent/runtime/packages/{product}/{version}` with the Agent bearer identity. The
`X-Content-SHA256` header is required, the stream is capped at 100 MiB, and the digest is verified
before the Agent passes the state-directory path and digest to the root helper. The helper opens
that path without following symlinks, copies it into a root-owned 0600 temporary file, verifies the
digest again, and deletes both copies on every outcome. Other products use the normal Git origin
flow; no shared `runtime-packages` directory is consulted.

Before any privileged Git command, the helper opens the checkout `.git` directory and `config` with
`O_NOFOLLOW`, requires root ownership and non-writable permissions, and parses the config using an
allowlist-only INI parser. Includes, filters, executable Git extensions, and `.git/info/attributes`
entries defining `filter=` are refused. Git is also run with system/global configuration disabled,
hooks disabled, and file transport enabled only for the already-validated private bundle.

R5.4a adds `database.schema.reconcile` and `database.table.maintenance`. Schema jobs accept only
the two local env paths used by Deno; OpenVault delivery is explicitly refused. The helper uses
fixed database adapters and never returns `MYSQL_PWD`, env-file contents, or secret-bearing
command errors. Table maintenance uses the closed seven-table allowlist, fixed `mariadb` argv,
the 1.2x rebuild disk guard, and reports `DATABASE_MAINTENANCE_NOTHING_OPTIMIZED` when an
optimize request cannot optimize any discovered table.

The Rust helper intentionally merges only the allowlisted `result.json` fields and recursively
redacts secret values, rather than merging arbitrary properties as Deno does; this contract-safe
deviation prevents result files from leaking credentials.

Database maintenance progress: the root helper optimizes all selected tables in one typed operation,
so the Agent reports the start and a periodic heartbeat instead of Deno's per-table "Rebuilding"
progress; the completion still lists every table with its own status, duration and reclaimed bytes.

## Database principals (R5.4b)

`database.principal` carries a lease UUID and one of `create`, `deliver`, or `revoke`. The Agent
fetches material from `/agent/database-principals/{job}/material`; the helper validates the UUIDs,
profile and bounded database fields, then uses the fixed DB release
`scripts/database-principal.py` for create/revoke or the fixed module adapter for delivery. The
adapter receives a minimal JSON document on stdin. Passwords are never argv, environment, logs,
progress, errors, or results. Only the documented fixed adapter error codes cross the API boundary.

`mnscloud.database.authentication.principal.v1` follows the same lease-bound material flow at
`/authentication/runtime/database-operations/{job}/material`, runs the fixed authentication
adapter, and returns only `caPem` on success or the host-mismatch/generic fixed error code. A
successful principal result is retried up to twelve times so an already-applied account is never
retired because result delivery failed.

The Rust helper deliberately runs these database adapters with `/` as their working directory.
Adapter paths are absolute and this prevents an arbitrary Agent working directory from affecting
relative-file behavior.
# R5.5a nginx edge

The `nginx-edge.manage` capability handles `nginx.edge` jobs for ThemeDomain vhosts. The agent
accepts only the Deno command set (`website.edge.domains`, domain activate/remove/inspect, config
test, and reload), validates FQDNs and location paths before sending a typed helper request, and
the root helper revalidates the request, renders from fixed validated values, writes atomically,
tests nginx and reloads it with the allowlisted commands below. Runtime reconcile apply for `mnscloud-nginx` is accepted;
ThemeDomain re-rendering is part of the same helper boundary and reports `themeDomains` in the
completion result.
The Rust Agent has no `[capabilities]` flags: it infers `nginx-edge.manage` from host state (nginx
is a trusted executable and `/etc/nginx/mnscloud` is a real root-owned, non-group/world-writable
directory). The agent registers the handler with that rule and the helper re-checks it at every
entry point; when it is off, job operations are refused and the internal re-render and render
revision do nothing, as in the Deno Agent. The `mnscloud_api` rate-limit zone (`limit_req`) is
rendered when `mnscloud.nginx.update` holds, inferred by the same rule the agent uses to announce
that capability: the regular product update script at
`/opt/mnscloud/mnscloud-nginx/scripts/update-nginx.sh` exists (the mnscloud-nginx runtime declares
the zone). Values come from the `[nginx.edge]` section of `/etc/mnscloud/agent-rust/agent.conf`
(Deno key names and defaults) and the `/etc/mnscloud/nginx.env` webapps overrides, re-read at every
operation.

Nginx edge test and reload commands are intentionally narrower than the Deno Agent, which runs the
configured strings with `sh -lc`. Rust never uses a shell and accepts only: test `nginx -t` or
`/usr/sbin/nginx -t`; reload `systemctl reload nginx` (absolute `/usr/bin/systemctl` or
`/bin/systemctl` accepted), `nginx -s reload` or `/usr/sbin/nginx -s reload`. Any other configured
string is refused. Executables must be root-owned, not group/world-writable, with every ancestor
verified. Configured directories must be absolute without `.`/`..`, and every ancestor must be a
root-owned real directory. The job payload domain is normalized (trim, lower case, one trailing dot
removed) before validation, as in Deno.

The helper applies an edge change as one transaction: every rendered file (and, for
`website.edge.domains`, the state file) is rendered before any write, all files are tested together,
and a failed write or nginx test restores every snapshot. A reload failure follows Deno parity: the
tested files remain installed and the reload error is returned. Certificate cleanup after a
successful domain removal unlinks live/archive entries without following symlinks and removes the
renewal `<domain>.conf` only when it is a regular file or a symlink (never a directory). The two internal
helper operations, `NginxEdgeRerender` and `NginxEdgeRenderRevision`, are reachable only by the
agent over the root-owned helper socket and have the same trust boundary as every other helper
operation.

Certificate detection is only an existence check: it follows the live PEM symlinks with normal
metadata calls and requires both `fullchain.pem` and `privkey.pem` to resolve to regular files.
# R5.5b certbot and website site

R5.5b adds `certbot.manage` (`certbot` jobs) and `mnscloud.webapps.site.v1` (`website.site` jobs).
The unprivileged Agent retains the API bearer and performs snapshot downloads and ACME API calls;
the root helper receives only typed operations. Certbot is accepted only as `certbot`, `/usr/bin/certbot`,
or `/snap/bin/certbot`, with root-owned, non-writable ancestors. Certbot issue, renew, and inspect use
the existing R5.5a nginx transaction and fixed argv construction. Renew's deploy hook is a fixed rendered
string of the allowlisted nginx test/reload argv; it is passed to certbot, never evaluated by a shell.

Website snapshots are streamed into the Agent's private staging area with a 100 MiB cap, bearer headers
only for the API origin, and SHA-256 verification. The helper copies and re-hashes the archive before
running the verified webapps script with the fixed env file. The hook exchange for wildcard certificates
uses a root-owned 0700 directory and typed helper operations rather than a shared directory owned by the
Agent. Capability availability is inferred from verified executable/script/config files; there are no
`[capabilities]` flags in the Rust Agent.

`website.edge.ensure` is orchestrated by the Agent: it reads the wildcard expiry, activates the HTTP edge,
renews a missing or under-30-day certificate through the helper's single background certbot run, waits for
the API-published DNS-01 value to be visible from every authoritative nameserver, and activates TLS. The
helper owns `/var/lib/mnscloud-agent-rust/website-acme`, validates hook requests against the requested base,
enforces one run and a 30-minute process-group timeout, and reuses the R5.5a nginx test/reload transaction.
The result is `{base, issued, expiresAt, path}`; certificate reporting failures are warnings, while an
ensure failure is reported to the API and fails the job.

Failures use `CERTBOT_COMMAND_NOT_IMPLEMENTED`, `CERTBOT_COMMAND_FAILED`, `WEBSITE_SITE_INSTALL_FAILED`,
and `WEBSITE_SITE_REMOVE_FAILED` (the latter two messages are bounded to 500 characters). This Rust
implementation deliberately uses no shell for privileged command execution; that and the fixed deploy
hook are the R5.5b deviations from the Deno implementation.

# R5.6 authentication lifecycle, ISP access, OpenVault TLS

`authentication.server.lifecycle` is registered only when the fixed authentication lifecycle adapter
and `/usr/bin/python3` are verified. The agent validates the job, and the helper validates it again,
then runs the adapter with the exact ordered JSON request and a bounded 15-minute process-group
timeout. The adapter owns its successful report, so the Rust dispatcher marks the handler as reported
and does not complete or fail the leased job; failures send the same installation report as Deno and
are logged as warnings.

Deliberate deviations from Deno: the job, server and lease identifiers must be UUIDs (Deno passes any
value to the adapter); a known action with invalid identifiers is reported as failed, an unknown action
is ignored like Deno. Python runs from the verified `/usr/bin/python3` instead of `python3` on `PATH`,
like every other R5 adapter. The adapter receives the API origin without `/api/v1`, the same value Deno
passes; the authentication adapters accept either form.

`network.access.provision.v1` is a declaration only: it is advertised when the verified ISP Edge
updater exists and `ISP_EDGE_ENABLED=1` is present in `/etc/mnscloud/isp-edge.env`, parsed with the
shared KEY=VALUE parser. The ISP Edge runtime uses the API callbacks; the Rust Agent has no executor
for this capability.

`openvault.tls.generate` and `openvault.tls.rotate` are `cyber.security` commands gated by
`mnscloud.openvault.update`. The helper executes the verified TLS script through verified bash with
discrete arguments, bounded output, a timeout of at least 180 seconds, and merges the last JSON object
line (or `{}` when there is none, like Deno) with `secretServerUUID`, `command`, and `status` using Deno's precedence. `docker.manage` is not
implemented by the Deno Agent and is intentionally not implemented here.

# R5.7 migration and implementation fencing

The root-only `mnscloud-agent-rust migrate` command moves an enrolled Deno Agent to Rust. It
requires `shadow_mode=false`, validates the Deno identity files at
`/var/lib/mnscloud/agent/agent.uuid` and `agent.token`, drains in-flight work, imports the identity
into the Rust identity path, stops and disables `mnscloud-agent.service`, activates the migration,
and enables/restarts `mnscloud-agent-rust.service`. `--drain-timeout-secs` defaults to 1800 and
`--health-timeout-secs` defaults to 180. Immediately before starting the target unit, the command
records the server's raw `lastHeartbeatAt` value in the journal; the health gate then requires the
target implementation, a present heartbeat different from that baseline, and a successful
`systemctl is-active --quiet` check. It never compares server timestamps with the local clock.
Progress is written to stderr and the final summary JSON is written to stdout.

`mnscloud-agent-rust rollback-to-deno` performs the reverse drain, activation, service, heartbeat
health gate, and finish sequence. An unfinished `to-rust` journal automatically takes the rollback
path. Failures after activation attempt server revert, disable Rust, restore a pre-migration Rust
identity when one existed (or remove the imported identity when it did not), restart the Deno unit,
wait for the baseline-relative Deno heartbeat gate, and finish the migration as Deno. The
rollback-to-deno operation itself is journaled with the same resumable steps as migrate; after
activation failure it reverts, disables Deno, starts Rust, waits for Rust health, and finishes as
Rust.

Both commands use `/var/lib/mnscloud/agent-rust/migration.json` (or the configured Rust state
directory) as a root-owned 0600 atomic journal. It records the direction, migration UUID, current
step, and whether a pre-migration Rust identity was backed up, so rerunning resumes idempotently.

Every authenticated Rust Agent request carries `X-MNSCloud-Agent-Implementation: rust`; the
heartbeat body also carries `implementation: "rust"`. The migration endpoints remain available
while an implementation is fenced. A fenced heartbeat or lease (HTTP 409,
`AGENT_IMPLEMENTATION_FENCED`) is logged clearly and retried with the normal bounded backoff.

R5.7 limits and compatibility: the API fences a request only after the Agent's first migration
activation (`implementationFenced`), so Rust Agents already installed that do not send
`X-MNSCloud-Agent-Implementation` keep working until they are migrated by this release or a later one.
A lease committed by a request authenticated just before the drain began can land after activation;
the migration has already stopped the old executor, so that lease only expires and is leased again.
When a drain response is lost, rollback recovers the migration UUID from the migration status. The
shadow Agent record of a former shadow installation stays in the platform and is removed there.
