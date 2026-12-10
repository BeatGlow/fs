#!/bin/bash
set -e

# Create the test tree in the export directory
export_dir="/home/test/export"
mkdir -p "$export_dir"
chown test:test "$export_dir"
chmod 755 "$export_dir"

# Source the test tree script to populate the directory
. /testtree.sh "$export_dir"
chown -R test:test "$export_dir"

# Create /var/run/sshd directory (required by sshd)
mkdir -p /run/sshd

# Start OpenSSH in foreground
exec /usr/sbin/sshd -D
