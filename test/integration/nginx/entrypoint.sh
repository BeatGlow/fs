#!/bin/bash
set -e

# Create the test tree
test_root="/usr/share/nginx/html"
mkdir -p "$test_root"
. /testtree.sh "$test_root"

# Create subdirectories for different formats with symlinks
for dir in json xml html; do
    mkdir -p "$test_root/$dir"
    # Create symbolic links to the files in the main directory
    ln -sf ../hello.txt "$test_root/$dir/hello.txt" || true
    ln -sf ../dir "$test_root/$dir/dir" || true
    ln -sf ../empty "$test_root/$dir/empty" || true
    ln -sf ../big.bin "$test_root/$dir/big.bin" || true
    ln -sf ../big.bin.sha256 "$test_root/$dir/big.bin.sha256" || true
    ln -sf ../link "$test_root/$dir/link" || true
    ln -sf ../escape "$test_root/$dir/escape" || true
    ln -sf ../many "$test_root/$dir/many" || true
    ln -sf ../large "$test_root/$dir/large" || true
    ln -sf ../names "$test_root/$dir/names" || true
    ln -sf ../ünïcödé.txt "$test_root/$dir/ünïcödé.txt" || true
done

# Start nginx in foreground
exec nginx -g 'daemon off;'
