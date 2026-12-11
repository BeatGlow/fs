#!/bin/bash
set -e

. /testtree.sh /srv/export
chown -R root:root /srv/export

# Implicit TLS on 990, plain and explicit TLS on 21. vsftpd is not PID 1:
# vsftpd 3.0.3 crashes a session whose data connection does a full TLS 1.3
# handshake instead of resuming, and as PID 1 that stopped the container.
/usr/sbin/vsftpd /etc/vsftpd-implicit.conf &
/usr/sbin/vsftpd /etc/vsftpd.conf &
wait -n
exit 1
