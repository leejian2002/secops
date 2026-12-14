#!/bin/bash
# C 批自测：scanwatch 滑窗/节奏/offset/轮转，rdns 正反查与降级。
set -u
cd "$HOME/secops-suite/secops" || exit 1
make build >/dev/null
BIN=./bin/secops
T=$(mktemp -d /tmp/sw.XXXXXX)
echo "== 临时目录 $T"

python3 - "$T/access.log" 0 40 <<'PY'
import sys
path, start, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
from datetime import datetime, timedelta
base = datetime(2026, 12, 14, 10, 0, 0) + timedelta(seconds=start)
out = []
for i in range(n):
    ts = (base + timedelta(seconds=i)).strftime("%d/%b/%Y:%H:%M:%S +0800")
    st = 200 if i < 5 else 404
    out.append(f'203.0.113.9 - - [{ts}] "GET /p{i} HTTP/1.1" {st} 123 "-" "sqlmap/1.8" rt=0.001 urt=-')
open(path, "a").write("\n".join(out) + "\n")
PY

echo "== 首轮：应产出 rhythm + scan"
$BIN scanwatch --log "$T/access.log" --state "$T/off.json"

echo "== 再跑一次：offset 已持久化，应无输出"
$BIN scanwatch --log "$T/access.log" --state "$T/off.json"
echo "-- 状态文件"; cat "$T/off.json"; echo

echo "== 追加 35 行 404：应再次产出 scan"
python3 - "$T/access.log" 60 35 <<'PY'
import sys
path, start, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
from datetime import datetime, timedelta
base = datetime(2026, 12, 14, 10, 0, 0) + timedelta(seconds=start)
out = []
for i in range(n):
    ts = (base + timedelta(seconds=i)).strftime("%d/%b/%Y:%H:%M:%S +0800")
    out.append(f'203.0.113.9 - - [{ts}] "GET /x{i} HTTP/1.1" 404 123 "-" "sqlmap/1.8" rt=0.001 urt=-')
open(path, "a").write("\n".join(out) + "\n")
PY
$BIN scanwatch --log "$T/access.log" --state "$T/off.json"

echo "== 轮转（copytruncate 语义）：清空日志后写入 1 行，新进程应能正常读"
: > "$T/access.log"
echo '198.51.100.9 - - [14/Dec/2026:11:00:00 +0800] "GET / HTTP/1.1" 200 1 "-" "Mozilla/5.0" rt=0.001 urt=-' >> "$T/access.log"
$BIN scanwatch --log "$T/access.log" --state "$T/off.json"; echo "  （无事件即符合预期，exit=$?）"

echo "== --rdns：TEST-NET 地址反查失败时应降级为 unknown，不报错"
python3 - "$T/access.log" 0 40 <<'PY'
import sys
path, start, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
from datetime import datetime, timedelta
base = datetime(2026, 12, 14, 12, 0, 0) + timedelta(seconds=start)
out = []
for i in range(n):
    ts = (base + timedelta(seconds=i)).strftime("%d/%b/%Y:%H:%M:%S +0800")
    st = 200 if i < 5 else 404
    out.append(f'203.0.113.9 - - [{ts}] "GET /r{i} HTTP/1.1" {st} 123 "-" "Googlebot/2.1" rt=0.001 urt=-')
open(path, "a").write("\n".join(out) + "\n")
PY
$BIN scanwatch --log "$T/access.log" --state "$T/offrdns.json" --rdns | head -40

echo "== rdns 单独验证（真实 DNS）"
$BIN rdns 8.8.8.8 --ua "Mozilla/5.0"
$BIN rdns 8.8.8.8 --ua "Googlebot/2.1"

rm -rf "$T"
echo "== 完成"
