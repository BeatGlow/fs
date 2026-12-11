#!/bin/bash
# Like the Apache image's entrypoint, but the tree is built on the first start only.
set -e

test_root="/usr/local/apache2/htdocs"
marker="/var/tmp/tree-built"

if [ ! -e "$marker" ]; then
    mkdir -p "$test_root/dav"
    # shellcheck source=/dev/null
    . /testtree.sh "$test_root"
    for name in hello.txt dir empty big.bin big.bin.sha256 link many "ünïcödé.txt"; do
        ln -sf "../$name" "$test_root/dav/$name"
    done
    touch "$marker"
fi

exec httpd -D FOREGROUND
