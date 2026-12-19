# mnscloud-agent-rust

The MNSCloud Linux Agent Rust implementation. R0 provides the workspace foundation, protocol-shaped
types, host detection, typed helper framing, release-key trust roots, and portable-build gates. The
Rust Agent preserves Agent protocol v1 and capability identifiers; protocol contracts and golden
fixtures are maintained by the contract workstream.

## Status

R2 adds API package download, idempotent enrollment, and release-cache publication. The main process runs unprivileged;
privileged operations go only through the typed root helper.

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

## Operator commands

Install a signed release as root with `install`; it requires the host tarball, `SHA256SUMS`,
`SHA256SUMS.minisig`, an API base URL, and an enrollment-token file. Add `--dry-run` to verify
the release without changing system files. To schedule a staged activation and restart:

```sh
mnscloud-agent-rust self-update --to 1.2.3 --config /etc/mnscloud/agent-rust/agent.conf
```

`UPDATE_SOURCE=api` is the default and downloads signed releases through the configured API. The API
installer can bootstrap a host directly:

```sh
curl -fsSL '<api>/api/v1/agent/rust/install.sh' | sudo MNSCLOUD_API_BASE='<api>' MNSCLOUD_ENROLLMENT_TOKEN='<token>' sh
```
