#!/bin/bash
set -x
cd /tmp
url=https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.4.7/clamav-1.4.7.linux.x86_64.deb
curl -L --max-time 40 -o /tmp/clamav.test.deb -r 0-5000000 "$url" -w 'code=%{http_code} size=%{size_download} speed=%{speed_download}\n' 2>&1 | tail -5
ls -l /tmp/clamav.test.deb 2>/dev/null
