#!/bin/sh
# Names and sizes that a listing page is likely to get wrong, for the
# LiteSpeed fixtures. The variant tests that compare names use mktree.sh's
# tree, so these live in a directory of their own.
# Usage: mkodd.sh ROOT
set -eu

root="${1:?usage: mkodd.sh ROOT}"
TZ=UTC
export TZ
file_time=202401031001.02
dir_time=202401031000.00

mkdir -p "$root/sub dir" "$root/a+b#c %dir"
echo "inside" > "$root/a+b#c %dir/in side.txt"
for name in "with space.txt" "100%.txt" "a%20b.txt" "a+b.txt" "c#d.txt" "q?x.txt" \
	"amp&amp;.txt" "quo\"te's.txt" "<tag>.txt" "col:on.txt" "ünïcödé.txt" "東京 – ’.flac"; do
	echo "odd" > "$root/$name"
done
# Longer than the width at which the page cuts the link text short.
echo "odd" > "$root/long-name-long-name-long-name-long-name-long-name-long-name-long-name-long-name.txt"

# Written bytes, not a hole: the 1.8 page reports the disk space a file takes
# when that is more than its length.
head -c 100000 /dev/zero > "$root/dense.bin"
# Sparse, so the image stays small: 1.4 GiB and just over 5 GiB.
truncate -s 1503238553 "$root/over-1gib.bin"
truncate -s 5368709121 "$root/over-4gib.bin"

find "$root" -type f -exec touch -t "$file_time" {} +
find "$root" -type d -exec touch -t "$dir_time" {} +
# A time before 1970, which the page sorts by a negative number.
echo "odd" > "$root/old.txt"
touch -t 196001020304.05 "$root/old.txt"
touch -t "$dir_time" "$root"
