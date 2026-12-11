#!/bin/bash
# Deterministic test tree shared by all integration test servers.
# Usage: source this file from server entrypoints or call directly with $1 as root dir.
set -e

export_dir="${1:-.}"

# A restarted container keeps its tree. TESTTREE_MARKER overrides the path
# for a local run of this script.
marker="${TESTTREE_MARKER:-/.testtree-done}"
if [ -e "$marker" ]; then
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

# Create a large directory for listing-size tests: 50000 files f000000 ... f049999,
# each holding its own name. One shell, no fork per file.
mkdir -p "$export_dir/large"
for ((i = 0; i < 50000; i++)); do
    printf -v name 'f%06d' "$i"
    printf '%s' "$name" > "$export_dir/large/$name"
done

# Create files whose names need escaping in URLs and listings
names_dir="$export_dir/names"
mkdir -p "$names_dir/sub %+# dir"
echo "percent" > "$names_dir/100%.txt"
echo "plus" > "$names_dir/a+b.txt"
echo "hash" > "$names_dir/c#d.txt"
echo "space" > "$names_dir/with space.txt"
echo "non-ascii" > "$names_dir/ñandú 日本.txt"
echo "inner" > "$names_dir/sub %+# dir/inner.txt"

touch "$marker"
