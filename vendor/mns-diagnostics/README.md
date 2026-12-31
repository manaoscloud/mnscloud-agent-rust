# Vendored SSH diagnostics

These five files are byte-identical copies from the `mnscloud-agent` repository at the commit
recorded in `SOURCE`. They must never be edited in this repository. Change the canonical files in
`mnscloud-agent`, then run `scripts/sync-diagnostics.sh /path/to/mnscloud-agent` and review the
resulting hashes.

`dispatcher.sh` is materialized executable by the Rust Agent; the other files are materialized
non-executable. The embedded copy is used for every install and self-update convergence.
