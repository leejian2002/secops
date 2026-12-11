#!/bin/bash
echo "=== os/disk ==="
cat /etc/os-release | head -4
df -h / | tail -1
free -m | head -2
uname -r
echo "=== packages ==="
dpkg -l | grep -E '^ii +(clamav|libclam)' || echo NO_CLAM_PKG
echo "=== binaries ==="
command -v clamscan freshclam clamd clamdscan || true
clamscan --version 2>&1 | head -1
freshclam --version 2>&1 | head -1
echo "=== services ==="
systemctl is-active clamav-freshclam clamav-daemon 2>&1
systemctl is-enabled clamav-freshclam clamav-daemon 2>&1
echo "=== db ==="
ls -la /var/lib/clamav 2>/dev/null | head -10
echo "=== apt sources ==="
grep -rhv '^#' /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null | grep -v '^$' | head -30
echo "=== apt policy clamav ==="
apt-cache policy clamav 2>&1 | head -12
echo "=== cpu/arch ==="
dpkg --print-architecture
nproc
