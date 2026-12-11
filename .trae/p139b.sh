#!/bin/bash
echo "=== toolchain ==="
for b in gcc g++ make cmake cargo rustc pkg-config; do
  printf '%-12s ' "$b"; command -v $b >/dev/null && $b --version 2>&1 | head -1 || echo MISSING
done
echo "=== apt versions ==="
apt-cache policy rustc cargo cmake libjson-c-dev libpcre2-dev libssl-dev libcurl4-openssl-dev libxml2-dev libbz2-dev libmilter-dev check libncurses5-dev
echo "=== network ==="
for u in https://www.clamav.net https://docs.clamav.net https://github.com https://packages.clamav.net https://crates.io; do
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$u" || echo FAIL)
  echo "$u -> $code"
done
echo "=== disk ==="
df -h / /tmp /var 2>/dev/null
echo "=== freshclam log tail ==="
tail -n 30 /var/log/clamav/freshclam.log 2>/dev/null || journalctl -u clamav-freshclam -n 20 --no-pager 2>/dev/null
echo "=== freshclam now ==="
timeout 60 freshclam --stdout 2>&1 | tail -20
