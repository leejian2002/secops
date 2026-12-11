#!/bin/bash
f=/tmp/clamav-1.4.7.linux.x86_64.deb
echo "=== top dirs ==="
dpkg-deb -c "$f" | awk '{print $6}' | cut -d/ -f2-3 | sort | uniq -c | sort -rn | head -30
echo "=== key paths ==="
dpkg-deb -c "$f" | awk '{print $6}' | grep -E '(bin/|sbin/|systemd/|\.service$|etc/clamav|share/clamav|clamd\.conf|freshclam\.conf)' | head -80
