#!/bin/bash
u=https://ghfast.top/https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.4.7/clamav-1.4.7.linux.x86_64.deb
curl -L --max-time 15 -o /dev/null -r 0-3000000 "$u" -w 'code=%{http_code} size=%{size_download} speed=%{speed_download}\n' 2>&1 | tail -2
