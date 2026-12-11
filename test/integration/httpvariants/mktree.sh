#!/bin/sh
# Deterministic tree for the HTTP listing variants: the same bytes and
# modification times in every image, so listings captured from different
# servers describe the same files.
# Usage: mktree.sh ROOT
set -eu

root="${1:?usage: mktree.sh ROOT}"
# touch -t is POSIX, so GNU, busybox and BSD agree. Times are UTC.
TZ=UTC
export TZ
file_time=202401031001.02
dir_time=202401031000.00

mkdir -p "$root/dir/sub" "$root/empty"
echo "hello, world" > "$root/hello.txt"
echo "a" > "$root/dir/a.txt"
echo "b" > "$root/dir/b.txt"
echo "deep" > "$root/dir/sub/deep.txt"
echo "spaced" > "$root/with space.txt"
echo "unicode" > "$root/ünïcödé.txt"

# 5 MiB of 'A', and the digest of it.
head -c 5242880 /dev/zero | tr '\0' 'A' > "$root/big.bin"
sha256sum "$root/big.bin" | awk '{print $1}' > "$root/big.bin.sha256"

# Files first, directories last: creating a file changes its directory's time.
find "$root" -type f -exec touch -t "$file_time" {} +
find "$root" -type d -exec touch -t "$dir_time" {} +
