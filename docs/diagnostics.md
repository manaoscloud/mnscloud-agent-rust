# Rust Agent SSH diagnostics convergence

The Rust Agent vendors the five canonical files from mnscloud-agent:
collector.py, dispatcher.sh, manage.py, db_account.py and diagnostic-client.pub.
vendor/mns-diagnostics/SOURCE records the source commit and SHA-256 for every file. The files
are embedded in the signed Rust Agent binary, so an install and every successful self-update use
the same reviewed bytes.

Each digest is checked in three places: the vendored file's `SOURCE` manifest, the hard-coded
expected constants beside the Rust `include_bytes!` declarations, and the embedded-bytes unit test.
The local gate compares `SOURCE` with those constants as well. A re-sync must come from a
`mnscloud-agent` commit named in `SOURCE`, and the resulting Rust constants and manifest must be
updated together for the change to be review-visible.

Do not edit the vendored files here. Change the canonical files in mnscloud-agent, then run:

    scripts/sync-diagnostics.sh /path/to/mnscloud-agent

The script copies the five files and rewrites SOURCE. The local gate checks those hashes without
network access.

After a root install activation, and after a privileged helper successfully activates a self-update,
the Agent materializes the embedded files in a fresh root-only 0700 temporary directory. Files
are created with O_NOFOLLOW and create_new, mode 0600, except executable dispatcher.sh (0755).
It then runs the canonical manage.py with python3 -I, cleared environment
(PATH=/usr/sbin:/usr/bin:/sbin:/bin, LC_ALL=C), a 120-second command limit and bounded output.
An existing account is updated when either installed dispatcher or collector differs; a missing
account is installed with the approved public key. A matching account is left unchanged. The five
newest backup directories under /var/backups/mns-diagnostics are retained, and a symlink at that
path is refused.

When /etc/mnscloud/db.env is a file, /usr/bin/mariadb is executable, and mns-diagnostics
exists, the embedded db_account.py is also run and its output is logged. If python3 is absent,
the Agent logs [mns-diagnostics] python3 not found; diagnostics convergence skipped; legacy hosts
such as CentOS 7 may need Python 3 installed separately.

Diagnostics convergence is Linux-only, root-only and best effort. Failures are logged with the
[mns-diagnostics] prefix and never fail an install, activation or Agent update; the next update
retries the work. The unprivileged Agent loop never performs this convergence.
