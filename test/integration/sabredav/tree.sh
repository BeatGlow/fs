#!/bin/bash
# Test tree for the SabreDAV container. Usage: tree.sh ROOT
# It holds no symlinks, because SabreDAV's file system backend lists a
# dangling one as an error. Names with characters that need percent-encoding
# in an href sit under weird/.
set -euo pipefail

root="${1:?usage: tree.sh ROOT}"
mkdir -p "$root"
cd "$root"

echo "hello, world" > hello.txt
echo "unicode" > "ünïcödé.txt"

mkdir -p dir/sub empty
echo a > dir/a.txt
echo b > dir/b.txt
echo deep > dir/sub/deep.txt

# 5 MiB whose content differs everywhere, so ranges served out of order change the checksum.
seq 1 700000 | head -c 5242880 > big.bin
sha256sum big.bin | awk '{print $1}' > big.bin.sha256

mkdir -p many
for i in $(seq 0 1499); do
	printf 'f%04d' "$i" > "many/$(printf 'f%04d' "$i")"
done

mkdir -p weird "weird/ünï dir"
for n in "a b.txt" "hash#tag.txt" "100%.txt" "plus+amp&eq=.txt" "quo'te.txt" "q?mark.txt" "ünï dir/x.txt"; do
	printf '%s\n' "$n" > "weird/$n"
done
