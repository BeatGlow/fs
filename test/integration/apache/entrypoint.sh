#!/bin/bash
set -e

# Create the test tree in the main directory
test_root="/usr/local/apache2/htdocs"
mkdir -p "$test_root"
. /testtree.sh "$test_root"

# Create subdirectories for different access patterns with links to the same files
for dir in dav dav-auth dav-digest index; do
    mkdir -p "$test_root/$dir"
    # Create symbolic links to the files in the main directory
    ln -sf ../hello.txt "$test_root/$dir/hello.txt" || true
    ln -sfn ../dir "$test_root/$dir/dir" || true
    ln -sfn ../empty "$test_root/$dir/empty" || true
    ln -sf ../big.bin "$test_root/$dir/big.bin" || true
    ln -sf ../big.bin.sha256 "$test_root/$dir/big.bin.sha256" || true
    ln -sf ../link "$test_root/$dir/link" || true
    ln -sf ../escape "$test_root/$dir/escape" || true
    ln -sfn ../many "$test_root/$dir/many" || true
    ln -sfn ../large "$test_root/$dir/large" || true
    ln -sfn ../names "$test_root/$dir/names" || true
    ln -sf ../sparse2g.bin "$test_root/$dir/sparse2g.bin" || true
    ln -sf ../ünïcödé.txt "$test_root/$dir/ünïcödé.txt" || true
done

# Start Apache in foreground
exec httpd -D FOREGROUND
