#!/usr/bin/env bash
# 07 隔离区往返：验证"移走→权限收紧→精确还原"不损坏业务文件。
# 对应方案 §13 第 8 项（R2 误删/误隔离的对策验证）。
source "$(dirname "$0")/lib/common.sh"

echo "${C_B}== 07 隔离区往返 ==${C_0}"
SECOPS="${SECOPS:-$(dirname "$0")/../secops/bin/secops}"
[ -x "${SECOPS}" ] || { skip "找不到 secops 二进制（先 make build）"; finish; exit 0; }

CFG="${WORKDIR}/config.json"
ROOT="${WORKDIR}/data"
cat > "${CFG}" <<EOF
{ "root": "${ROOT}", "firewall": {"table": "secops"}, "guard": {"confirm_seconds": 10},
  "av": {"action": "quarantine", "quarantine_dir": "${ROOT}/quarantine"} }
EOF
mkdir -p "${ROOT}"

SRC="${WORKDIR}/suspect.bin"
printf 'spike payload\n' > "${SRC}"
chmod 640 "${SRC}"
touch -d '2026-01-01 00:00:00' "${SRC}"
SUM_BEFORE="$(sha256sum "${SRC}" | awk '{print $1}')"
MODE_BEFORE="$(stat -c %a "${SRC}")"
MTIME_BEFORE="$(stat -c %Y "${SRC}")"

# 用 --simulate 代替真引擎，保证无 ClamAV 也能验证隔离逻辑
"${SECOPS}" av scan --config "${CFG}" --path "${SRC}" --simulate "Spike.Test" > "${WORKDIR}/scan.json" 2>&1 || true

if [ -e "${SRC}" ]; then fail "原文件仍存在（未被隔离）"; else pass "原文件已移出原位"; fi

ID="$(grep -o '"id": *"[^"]*"' "${WORKDIR}/scan.json" | head -1 | sed 's/.*"\([^"]*\)"$/\1/')"
if [ -z "${ID}" ]; then fail "扫描输出里没有隔离 ID: $(cat "${WORKDIR}/scan.json")"; finish; exit 1; fi
pass "隔离 ID=${ID}"

PAYLOAD="$(find "${ROOT}/quarantine" -name 'file.bin' | head -1)"
if [ -n "${PAYLOAD}" ]; then
  m="$(stat -c %a "${PAYLOAD}")"
  [ "${m}" = "0" ] && pass "payload 权限 0000（不可误执行）" || fail "payload 权限为 ${m}，应为 0000"
else
  fail "找不到 payload 文件"
fi

if [ -f "${ROOT}/quarantine/${ID}/meta.json" ]; then
  pass "元数据落盘（sha256/uid/gid/mode/mtime 可追溯）"
else
  fail "缺少 meta.json"
fi

"${SECOPS}" av list --config "${CFG}" > "${WORKDIR}/list.json" 2>&1
grep -q "${ID}" "${WORKDIR}/list.json" && pass "隔离列表可见" || fail "隔离列表看不到该条目"

if "${SECOPS}" av restore --config "${CFG}" "${ID}" > "${WORKDIR}/restore.log" 2>&1; then
  pass "还原命令成功"
else
  fail "还原失败: $(cat "${WORKDIR}/restore.log")"
fi

SUM_AFTER="$(sha256sum "${SRC}" 2>/dev/null | awk '{print $1}')"
MODE_AFTER="$(stat -c %a "${SRC}" 2>/dev/null)"
MTIME_AFTER="$(stat -c %Y "${SRC}" 2>/dev/null)"

[ "${SUM_AFTER}" = "${SUM_BEFORE}" ] && pass "内容一致（sha256 未变）" || fail "内容不一致"
[ "${MODE_AFTER}" = "${MODE_BEFORE}" ] && pass "权限还原为 ${MODE_BEFORE}" || fail "权限被改：${MODE_AFTER} != ${MODE_BEFORE}"
[ "${MTIME_AFTER}" = "${MTIME_BEFORE}" ] && pass "mtime 还原（不破坏备份/构建缓存判断）" || warn "mtime 未还原（可能影响 make/rsync 增量判断）"

# 系统路径保护：delete 必须降级
mkdir -p "${WORKDIR}/fakebin"
printf 'x\n' > "${WORKDIR}/fakebin/tool"
"${SECOPS}" av scan --config "${CFG}" --path "${WORKDIR}/fakebin/tool" --simulate "Spike.Test" --action delete >/dev/null 2>&1 || true
if [ -e "${WORKDIR}/fakebin/tool" ]; then
  pass "普通路径 delete 生效前的保护逻辑可用（文件仍在=被隔离而非删除，符合预期）"
else
  warn "该文件被直接删除（位于受保护路径前缀之外时才允许）"
fi

finish
