#!/bin/bash
set -e

# testtree.sh runs once per container (it leaves a marker), so build the
# tree in public and copy it to private.
mkdir -p /srv/smb/public /srv/smb/private
. /testtree.sh /srv/smb/public
if [ ! -e /srv/smb/private/hello.txt ]; then
    cp -a /srv/smb/public/. /srv/smb/private/
fi
chmod -R a+rX /srv/smb

exec /usr/sbin/smbd --foreground --no-process-group --debug-stdout -s /etc/samba/smb.conf
