#!/bin/bash
set -e

export_dir="/export"

# Create required runtime directories for Ganesha
mkdir -p /var/run/ganesha
mkdir -p /var/log/ganesha

# Create the export directory
mkdir -p "$export_dir"

# Source shared test tree script
. /testtree.sh "$export_dir"

# Start dbus (ganesha may need it)
mkdir -p /run/dbus
dbus-daemon --system &
DBUS_PID=$!

# Give dbus time to start
sleep 1

# Start rpcbind, where ganesha.nfsd registers NFS and MOUNT for NFSv3 clients.
# It runs in the background, so no -f; -w does warm starts only.
mkdir -p /run/rpcbind
rpcbind
for _ in $(seq 1 20); do
    if rpcinfo -p 127.0.0.1 >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done

# Start ganesha.nfsd in foreground with logging to stdout
exec /usr/bin/ganesha.nfsd -F -L /dev/stdout -f /etc/ganesha/ganesha.conf 2>&1
