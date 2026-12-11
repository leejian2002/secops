#!/bin/bash
set -e
d=/tmp/cdeb
rm -rf $d; mkdir -p $d
dpkg-deb -x /tmp/clamav-1.4.7.linux.x86_64.deb $d
echo "=== freshclam sample key lines ==="
grep -vE '^\s*#|^\s*$' $d/usr/local/etc/freshclam.conf.sample | head -40
echo "=== clamd sample key lines ==="
grep -vE '^\s*#|^\s*$' $d/usr/local/etc/clamd.conf.sample | head -40
echo "=== binary deps ==="
ldd $d/usr/local/bin/clamscan 2>&1 | head -20
echo "=== version string ==="
$d/usr/local/bin/clamscan --version 2>&1 | head -2
