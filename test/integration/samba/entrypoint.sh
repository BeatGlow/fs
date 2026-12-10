#!/bin/bash
set -e

# testtree.sh runs once per container (it leaves a marker), so build the
# tree in public and copy it to private and, in part, to music, which only
# alice may enter.
mkdir -p /srv/smb/public /srv/smb/private /srv/smb/music
. /testtree.sh /srv/smb/public
if [ ! -e /srv/smb/private/hello.txt ]; then
    cp -a /srv/smb/public/. /srv/smb/private/
fi
if [ ! -e /srv/smb/music/hello.txt ]; then
    cp -a /srv/smb/public/dir/. /srv/smb/music/
    cp /srv/smb/public/hello.txt /srv/smb/music/
fi
chmod -R a+rX /srv/smb/public /srv/smb/private
chown -R alice:alice /srv/smb/music
chmod -R u+rX,go-rwx /srv/smb/music

# SMB_MAX_PROTOCOL (SMB2_02 to SMB3_11) lowers server max protocol for the
# dialect matrix of make integration-smb.
if [ -n "$SMB_MAX_PROTOCOL" ]; then
    sed -i "s/^\( *server max protocol = \).*/\1$SMB_MAX_PROTOCOL/" /etc/samba/smb.conf
fi

# SMB_ENCRYPT (default, desired or required) sets server smb encrypt, and
# SMB_CIPHERS (for example AES-256-CCM) the encryption algorithms.
if [ -n "$SMB_ENCRYPT" ]; then
    sed -i "s/^\( *server smb encrypt = \)default$/\1$SMB_ENCRYPT/" /etc/samba/smb.conf
fi
if [ -n "$SMB_CIPHERS" ]; then
    sed -i "s/^\( *server smb3 encryption algorithms = \).*/\1$SMB_CIPHERS/" /etc/samba/smb.conf
fi

# SMB_SIGNING (auto or mandatory) sets server signing.
if [ -n "$SMB_SIGNING" ]; then
    sed -i "s/^\( *server signing = \).*/\1$SMB_SIGNING/" /etc/samba/smb.conf
fi

exec /usr/sbin/smbd --foreground --no-process-group --debug-stdout -s /etc/samba/smb.conf
