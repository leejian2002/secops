#!/bin/bash
# 复查：管理台"最近命中"能从真实 fail2ban.log 解析出已脱敏记录。
set -u
BIN="$HOME/secops-suite/secops/bin/secops"
DIR=/tmp/f2bb2
URL=http://127.0.0.1:18443
cleanup() { sudo pkill -f 'listen 127.0.0.1:18443' 2>/dev/null || true; sudo rm -rf "$DIR"; echo "== 已清理"; }
trap cleanup EXIT
sudo pkill -f 'listen 127.0.0.1:18443' 2>/dev/null || true
sudo rm -rf "$DIR"
sudo install -d -o "$(id -un)" -g "$(id -gn)" -m 700 "$DIR"
sudo nohup "$BIN" web --config /etc/secops/config.json --listen 127.0.0.1:18443 --users-file "$DIR/users.json" >"$DIR/web.log" 2>&1 &
for _ in $(seq 1 60); do curl -sf -o /dev/null "$URL/" && break; sleep 0.25; done
J="$DIR/jar"
curl -s -c "$J" -H 'Content-Type: application/json' \
  -d '{"username":"verify.temp","password":"Verify2026Aaa"}' "$URL/api/v1/auth/setup" >/dev/null
curl -s -b "$J" "$URL/api/v1/f2b/status" | python3 -c '
import json,sys
d=json.load(sys.stdin)
print("recent_bans=",json.dumps(d.get("recent_bans"),ensure_ascii=False))
print("nft_tables=",d.get("f2b_nft_tables"))
'
