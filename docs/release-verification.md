# Release verification

Download the release tarball, `SHA256SUMS`, and `SHA256SUMS.minisig` from the GitHub release. Verify
the signed checksum manifest before extracting the binary:

```sh
minisign -Vm SHA256SUMS -P '<trusted public key>'
sha256sum -c SHA256SUMS
```

The public key is also embedded in the Agent binary and the repository copy is
`keys/minisign-2026-12-25b.pub`.

## Key history

- `7FB79D2397C9251A` (2026-12-18) was retired on 2026-12-25 because its secret was lost with the
  GitHub Actions secret store. Releases through v0.1.13 are signed with it. Installed v0.1.3-v0.1.13
  binaries trust only that key and must be reinstalled.
- `B5191CA46E5850E7` (2026-12-25) was retired the same day; its secret was exposed in a local CI
  run log (destroyed), and it never signed a release.
- `84C1D7EA5F9F5D7B` (2026-12-25b) is the current key, stored as the local CI release secret
  `AGENT_RUST_MINISIGN_KEY`, with a backup outside CI.
