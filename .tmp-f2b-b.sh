#!/bin/bash
# B 批自测：启用前 dryrun 闸门、unban、最近命中、nft 表自检。
set -u
BIN="$HOME/secops-suite/secops/bin/secops"
DIR=/tmp/f2bb
URL=http://127.0.0.1:18443
LOG=/var/log/nginx/access.secops.log
HAD_LOG=0
sudo test -e "$LOG" && HAD_LOG=1

cleanup() {
  sudo pkill -f 'listen 127.0.0.1:18443' 2>/dev/null || true
  [ "$HAD_LOG" = "0" ] && sudo rm -f "$LOG"
  sudo rm -rf "$DIR"
  echo "== 已清理临时实例/账号/日志（原日志存在=$HAD_LOG）"
}
trap cleanup EXIT

sudo pkill -f 'listen 127.0.0.1:18443' 2>/dev/null || true
sudo rm -rf "$DIR"
sudo install -d -o "$(id -un)" -g "$(id -gn)" -m 700 "$DIR"
sudo nohup "$BIN" web --config /etc/secops/config.json --listen 127.0.0.1:18443 --users-file "$DIR/users.json" >"$DIR/web.log" 2>&1 &
for _ in $(seq 1 60); do curl -sf -o /dev/null "$URL/" && break; sleep 0.25; done
J="$DIR/jar"
SETUP=$(curl -s -c "$J" -H 'Content-Type: application/json' \
  -d '{"username":"verify.temp","password":"Verify2026Aaa"}' "$URL/api/v1/auth/setup")
CSRF=$(printf '%s' "$SETUP" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')

show_status() {
  curl -s -b "$J" "$URL/api/v1/f2b/status" | python3 -c '
import json,sys
d=json.load(sys.stdin)
b=d.get("recent_bans") or []
print("recent_bans=",len(b),"首条=",b[-1] if b else None,"error=",d.get("recent_bans_error"))
print("nft_tables=",d.get("f2b_nft_tables"))
for w in d.get("warnings") or []: print("warn:",w[:60])
'
}

echo "== status：最近命中（应已脱敏）与 f2b-* nft 表"
show_status

echo "== 启用闸门（日志不存在时必须 400，且不落盘）"
sudo rm -f "$LOG"
curl -s -w '\nhttp=%{http_code}\n' -b "$J" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"name":"nginx-secops-scan","enabled":true,"confirm":true,"shadow":true}' "$URL/api/v1/f2b/jail" | head -c 400

echo "== 造样本日志后 preview（应给出 matched>0）"
sudo bash -c "cat > $LOG <<'EOF'
203.0.113.9 - - [14/Dec/2026:10:00:00 +0800] \"GET /.env HTTP/1.1\" 404 153 \"-\" \"Mozilla/5.0\" rt=0.001 urt=-
203.0.113.10 - - [14/Dec/2026:10:00:01 +0800] \"GET /backup/db.sql HTTP/1.1\" 404 153 \"-\" \"Mozilla/5.0\" rt=0.001 urt=-
198.51.100.7 - - [14/Dec/2026:10:00:02 +0800] \"GET /api HTTP/1.1\" 200 512 \"-\" \"Mozilla/5.0\" rt=0.01 urt=0.01
EOF"
chmod 640 "$LOG" 2>/dev/null || true
curl -s -b "$J" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"name":"nginx-secops-scan","enabled":true,"dry_run":true}' "$URL/api/v1/f2b/jail" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print("regex=",d.get("regex"),"regex_error=",d.get("regex_error"))'

echo "== 带命中日志启用（影子期）"
curl -s -b "$J" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"name":"nginx-secops-scan","enabled":true,"confirm":true,"shadow":true}' "$URL/api/v1/f2b/jail" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); r=d.get("result") or {}; print("ok=",d.get("ok"),"tested=",r.get("tested"),"reloaded=",r.get("reloaded"),"err=",d.get("error"))'
sudo fail2ban-client status 2>&1 | grep 'Jail list'

echo "== 停用"
curl -s -b "$J" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"name":"nginx-secops-scan","enabled":false,"confirm":true}' "$URL/api/v1/f2b/jail" >/dev/null
sudo fail2ban-client status 2>&1 | grep 'Jail list'

echo "== unban：先手工封一个文档地址再通过 API 解封"
sudo fail2ban-client set sshd banip 203.0.113.250 >/dev/null 2>&1
sudo fail2ban-client status sshd 2>&1 | grep 'Banned IP list'
curl -s -w '\nhttp=%{http_code}\n' -b "$J" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"jail":"sshd","ip":"203.0.113.250","confirm":true}' "$URL/api/v1/f2b/unban" | head -c 400
sudo fail2ban-client status sshd 2>&1 | grep 'Banned IP list'

echo "== CLI unban 用法（无 --yes 只打印）"
"$BIN" f2b unban sshd 203.0.113.250

echo "== 完成"
