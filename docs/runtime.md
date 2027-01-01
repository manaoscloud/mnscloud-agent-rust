# Runtime framework (R5.1)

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

The collector reads `/etc/mnscloud/openvault.env`, performs a five-second HTTPS seal-status read,
and reports `unsealed`, `sealed`, `uninitialized`, or `unreachable`, with seal type and certificate
expiry when available. An absent or invalid configuration reports no heartbeat field.
