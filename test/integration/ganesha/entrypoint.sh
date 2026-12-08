#!/bin/bash
set -e

export_dir="/export"

# Create required runtime directories for Ganesha
mkdir -p /var/run/ganesha
mkdir -p /var/log/ganesha

# Create the export directory
mkdir -p "$export_dir"

# Create test files
echo "hello, world" > "$export_dir/hello.txt"

# Create subdirectory with files
mkdir -p "$export_dir/dir/sub"
echo "a" > "$export_dir/dir/a.txt"
echo "b" > "$export_dir/dir/b.txt"
echo "deep" > "$export_dir/dir/sub/deep.txt"

# Create empty directory
mkdir -p "$export_dir/empty"

# Create 5 MiB file with deterministic content (repeating 'A' pattern)
head -c 5242880 /dev/zero | tr '\0' 'A' > "$export_dir/big.bin"

# Create SHA256 hash file
sha256sum "$export_dir/big.bin" | awk '{print $1}' > "$export_dir/big.bin.sha256"

# Create relative symlink
cd "$export_dir"
ln -s hello.txt link
cd /

# Create symlink escaping the export (as a symlink, not resolving it)
ln -s ../../etc/passwd "$export_dir/escape"

# Create directory with many files for READDIR paging tests
mkdir -p "$export_dir/many"
for i in {0..1499}; do
    printf "f%04d" "$i" > "$export_dir/many/f$(printf '%04d' "$i")"
done

# Create file with unicode name
echo "unicode" > "$export_dir/ünïcödé.txt"

# Start dbus (ganesha may need it)
mkdir -p /run/dbus
dbus-daemon --system --nofork &
DBUS_PID=$!

# Give dbus time to start
sleep 1

# Start ganesha.nfsd in foreground with logging to stdout
exec /usr/bin/ganesha.nfsd -F -L /dev/stdout -f /etc/ganesha/ganesha.conf
