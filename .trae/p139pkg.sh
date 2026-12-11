#!/bin/bash
f=/tmp/clamav-1.4.7.linux.x86_64.deb
echo "=== control ==="
dpkg-deb -I $f
echo "=== top dirs ==="
dpkg-deb -c $f | awk '{print $6}' | grep -E '^\./(usr|etc|lib|opt|var)' | cut -d/ -f2-3 | sort | uniq -c | sort -rn | head -40
echo "=== binaries/units/configs ==="
dpkg-deb -c $f | grep -E '/(bin|sbin|lib/systemd|etc|share/clamav|var/lib)/' | head -80
