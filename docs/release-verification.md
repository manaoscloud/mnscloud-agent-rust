# Release verification

Download the release tarball, `SHA256SUMS`, and `SHA256SUMS.minisig` from the GitHub release. Verify
the signed checksum manifest before extracting the binary:

```sh
minisign -Vm SHA256SUMS -P '<trusted public key>'
sha256sum -c SHA256SUMS
```

The public key is also embedded in the Agent binary and the repository copy is
`keys/minisign-2026-12-18.pub`. A rotation adds the new public key to
`agent-rust-core/src/release_keys.rs` in a release signed by an existing trusted key. The new key is
then used for later releases; the old key remains trusted during the transition needed to verify the
previous release and is removed only in a subsequently signed release.
