# mnscloud-agent-rust

The MNSCloud Linux Agent Rust implementation. R0 provides the workspace foundation, protocol-shaped
types, host detection, typed helper framing, release-key trust roots, and portable-build gates. The
Rust Agent preserves Agent protocol v1 and capability identifiers; protocol contracts and golden
fixtures are maintained by the contract workstream.

## Status

`mnscloud-agent-rust version` and the initial enrollment/heartbeat run loop are implemented in R1a.
The other lifecycle subcommands return `not implemented in R1a` and exit with status 2. The main process is designed to run unprivileged;
privileged operations will be added only through the typed root helper, never free command execution.

The repository targets static `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` builds,
with one active Agent per host and protocol/capability parity defined by `contracts/agent-protocol/v1`
in a later contract change. Releases use minisign signatures, embedded public-key rotation support,
CycloneDX SBOMs, and GitHub build provenance attestations.

## Development

Rust is pinned in `rust-toolchain.toml`. Run `scripts/local-gate.sh`; it runs all checks inside one
pinned container and cleans up its containers. The host does not need a Rust installation. CI also
runs the reusable MNSCloud security scan with Rust and Bash Opengrep rules. CodeQL is not enabled in
R0 because the repository's required security workflow is the authoritative cross-repository gate.

See [docs/release-verification.md](docs/release-verification.md) for host-side release verification.
See [docs/configuration.md](docs/configuration.md) and [docs/protocol-client.md](docs/protocol-client.md)
for the R1a configuration and protocol notes.
