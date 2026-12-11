#!/bin/bash
set -e

. /testtree.sh /srv/export
chown -R root:root /srv/export

# -l unix: system users; anonymous logins map to the ftp user (no -E).
# -A: chroot everyone. -i: no anonymous uploads. -Y 1: TLS allowed.
# -C 10: at most 10 sessions per address. -H: no reverse DNS lookups.
# -L 50000:15: list up to 50000 files (the default 2000 cuts large/ short).
exec /usr/sbin/pure-ftpd -l unix -A -i -Y 1 -c 50 -C 10 -H -L 50000:15 \
    -p 21200:21209 -O clf:/dev/stdout
