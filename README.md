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
See [docs/cyber.md](docs/cyber.md) for the Cyber Security inventory capability and its limits.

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

## Release distribution

The repository is private, so hosts never download releases from GitHub. The MNSCloud API serves the signed release files.

Remote updates queued through the MNSCloud API (`POST /monitoring/agents/{uuid}/update` with product `mnscloud-agent-rust`, or the App update action) require Rust Agent 0.1.11 or newer, the first release that downloads signed packages from the API (`UPDATE_SOURCE=api`) and enrolls idempotently; older Rust Agents are reported as not supporting remote updates and are reinstalled with the API installer. The Deno Agent keeps its own minimum.

In DEV, the Auto Release workflow step `Publish runtime release cache`
(`scripts/publish-release-cache.sh`) uploads the two musl tarballs, `SHA256SUMS`, and `SHA256SUMS.minisig`
as base64 JSON to `POST /api/v1/runtime/releases/artifacts` using the release-sync token, then publishes
the catalog entry with `POST /api/v1/runtime/releases/publish`; the API keeps the five newest versions per product.

In PROD, workspace production promotion downloads the GitHub release assets, checks them against
`SHA256SUMS` and the GitHub asset digest, and uploads them with the promotion token before promoting the catalog entry.

Hosts read `GET /api/v1/agent/runtime/artifacts/mnscloud-agent-rust/<version|latest>` and the files
under it, authenticated as an enrolled Rust Agent (agent UUID header plus agent token) or with a
pending, unexpired enrollment token (installer only). The installer and `UPDATE_SOURCE=api` still
verify minisign and SHA-256 locally; the API is a cache, not a trust anchor.

Each upload request is up to about 1.34x the file size because of base64. The edge gateway and API
host proxy give `/api/v1/runtime/releases/artifacts` its own body limit; the API reads at most
48 MiB of JSON and 32 MiB per file. A `413 Request Entity Too Large` from nginx during publishing
means one of those proxies is missing that route.

If `Publish runtime release cache` fails after the tag exists, fix the cause and run `gh run rerun <run-id> --failed`.
The job rebuilds, re-signs, and re-uploads the four files together (`--clobber`) so the set stays consistent, then attests the tarballs.
