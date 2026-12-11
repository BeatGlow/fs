#!/bin/bash
set -e

# SMB_MIN_PROTOCOL (SMB2_02 to SMB3_11) sets server min protocol, which the
# base image leaves at SMB2_02. The base entrypoint still applies
# SMB_MAX_PROTOCOL and the other variables.
if [ -n "$SMB_MIN_PROTOCOL" ]; then
    sed -i "s/^\( *server min protocol = \).*/\1$SMB_MIN_PROTOCOL/" /etc/samba/smb.conf
    grep -q "^ *server min protocol = $SMB_MIN_PROTOCOL\$" /etc/samba/smb.conf || {
        echo "entrypoint-minproto: server min protocol not set in smb.conf" >&2
        exit 1
    }
fi

exec /entrypoint.sh "$@"
