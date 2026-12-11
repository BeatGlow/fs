#!/bin/bash
# Deterministic test tree shared by all integration test servers.
# Usage: source this file from server entrypoints or call directly with $1 as root dir.
set -e

export_dir="${1:-.}"

# A restarted container keeps its tree; regenerating 100k files is slow.
# TESTTREE_MARKER and TESTTREE_LARGE_COUNT exist so the generator can be run
# outside a container.
marker="${TESTTREE_MARKER:-/.testtree-done}"
if [ -e "$marker" ]; then
    # shellcheck disable=SC2317
    return 0 2>/dev/null || exit 0
fi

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
ln -sfn hello.txt link
cd /

# Create symlink escaping the export (as a symlink, not resolving it)
ln -sfn ../../etc/passwd "$export_dir/escape"

# Create directory with many files for READDIR paging tests
mkdir -p "$export_dir/many"
for i in {0..1499}; do
    printf "f%04d" "$i" > "$export_dir/many/f$(printf '%04d' "$i")"
done

# Create file with unicode name
echo "unicode" > "$export_dir/ünïcödé.txt"

# Directory with names that need escaping in URLs and XML
names="$export_dir/names"
mkdir -p "$names/sub %+# dir"
printf 'percent\n' > "$names/100%.txt"
printf 'plus\n' > "$names/a+b.txt"
printf 'hash\n' > "$names/c#d.txt"
printf 'space\n' > "$names/with space.txt"
printf 'non-ascii\n' > "$names/ñandú 日本.txt"
printf 'inner\n' > "$names/sub %+# dir/inner.txt"

# Directory with a very large listing: f000000 ... f099999, each file holds
# its own name. One shell, no fork per file.
large="$export_dir/large"
large_count="${TESTTREE_LARGE_COUNT:-100000}"
mkdir -p "$large"
cd "$large"
for ((i = 0; i < large_count; i++)); do
    printf -v name 'f%06d' "$i"
    printf '%s' "$name" > "$name"
done
cd /

# 2 GiB sparse file whose last 16 bytes are END-OF-SPARSE-2G
truncate -s 2147483648 "$export_dir/sparse2g.bin"
printf 'END-OF-SPARSE-2G' | dd of="$export_dir/sparse2g.bin" bs=1 seek=2147483632 conv=notrunc status=none

touch "$marker"
