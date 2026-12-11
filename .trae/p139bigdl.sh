#!/bin/bash
cd /tmp
u=https://ghfast.top/https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.4.7/clamav-1.4.7.linux.x86_64.deb
for i in 1 2 3 4 5; do
  curl -L -C - --retry 5 --retry-delay 3 --connect-timeout 20 -o /tmp/clamav-1.4.7.linux.x86_64.deb "$u" > /tmp/cl-dl.log 2>&1 && break
  sleep 3
done
ls -l /tmp/clamav-1.4.7.linux.x86_64.deb
sha256sum /tmp/clamav-1.4.7.linux.x86_64.deb
echo DONE
