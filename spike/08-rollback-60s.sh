#!/usr/bin/env bash
# 08 60 秒确认窗口与自动回滚：验证"改错也不至于失联"的核心机制。
# 对应方案 §13 第 9 项（R1 自锁对策）。
source "$(dirname "$0")/lib/common.sh"
require_root
need nft || { skip "无 nft"; finish; exit 0; }

echo "${C_B}== 08 确认窗口与自动回滚 ==${C_0}"
SECOPS="${SECOPS:-$(dirname "$0")/../secops/bin/secops}"
[ -x "${SECOPS}" ] || { skip "找不到 secops 二进制（先 make build）"; finish; exit 0; }

TBL="secops_rb_$$"
CFG="${WORKDIR}/config.json"; ROOT="${WORKDIR}/data"
POL="${WORKDIR}/fw.json"
mkdir -p "${ROOT}"
cat > "${CFG}" <<EOF
{ "root": "${ROOT}", "firewall": {"table": "${TBL}"}, "guard": {"confirm_seconds": 10},
  "api": {"allow_uids": [0]}, "av": {"quarantine_dir": "${ROOT}/quarantine"} }
EOF
cat > "${POL}" <<EOF
{ "table": "${TBL}", "allow": ["203.0.113.7/32"], "manual_deny": ["198.51.100.0/24"] }
EOF

cleanup_tbl() { nft delete table inet "${TBL}" 2>/dev/null || true; }
trap 'cleanup_tbl; cleanup' EXIT

base_tables="$(nft list tables | wc -l)"

# --- 场景 A：应用后不确认 → 应自动回滚 ---
"${SECOPS}" fw apply --config "${CFG}" --policy "${POL}" > "${WORKDIR}/apply1.json" 2>&1 || {
  fail "首次 apply 失败: $(cat "${WORKDIR}/apply1.json")"; finish; exit 1; }
nft list table inet "${TBL}" >/dev/null 2>&1 && pass "apply 后表已存在（变更生效）" || fail "apply 后表不存在"
TOK="$(grep -o '"token": *"[^"]*"' "${WORKDIR}/apply1.json" | head -1 | sed 's/.*"\([^"]*\)"$/\1/')"
[ -n "${TOK}" ] && pass "拿到确认令牌" || fail "未生成确认令牌"
[ -f "${ROOT}/pending.json" ] && pass "待确认状态已落盘（重启不会丢倒计时）" || fail "pending.json 缺失"

echo "  等待确认窗口到期（10s）…"
timeout 30 "${SECOPS}" guard-watch --config "${CFG}" --token "${TOK}" > "${WORKDIR}/guard.log" 2>&1 || true
nft list table inet "${TBL}" >/dev/null 2>&1 && fail "超时未回滚，表仍然存在" || pass "超时后自动回滚（表已撤销）"
[ -f "${ROOT}/pending.json" ] && fail "回滚后 pending.json 未清理" || pass "pending.json 已清理"
now_tables="$(nft list tables | wc -l)"
[ "${now_tables}" = "${base_tables}" ] && pass "表数量回到基线（无残留）" || warn "表数量与基线不同: ${now_tables} vs ${base_tables}"

# --- 场景 B：应用后及时确认 → 不回滚 ---
"${SECOPS}" fw apply --config "${CFG}" --policy "${POL}" > "${WORKDIR}/apply2.json" 2>&1 || fail "第二次 apply 失败"
TOK2="$(grep -o '"token": *"[^"]*"' "${WORKDIR}/apply2.json" | head -1 | sed 's/.*"\([^"]*\)"$/\1/')"
"${SECOPS}" fw confirm --config "${CFG}" "${TOK2}" > "${WORKDIR}/confirm.log" 2>&1 && pass "确认成功" || fail "确认失败: $(cat "${WORKDIR}/confirm.log")"
[ -f "${ROOT}/pending.json" ] && fail "确认后 pending.json 未清理" || pass "确认后 pending 清理"
sleep 12
nft list table inet "${TBL}" >/dev/null 2>&1 && pass "确认后过了窗口仍保留（符合预期）" || fail "确认后表被误删"
timeout 30 "${SECOPS}" guard-watch --config "${CFG}" > "${WORKDIR}/guard2.log" 2>&1 || true
nft list table inet "${TBL}" >/dev/null 2>&1 && pass "无待确认时 guard-watch 是空操作" || fail "无待确认时仍回滚了"

# --- 场景 C：阻断级冲突必须拒绝应用（且不落表） ---
cat > "${WORKDIR}/bad.json" <<EOF
{ "table": "${TBL}", "allow": ["10.1.2.3/32"], "manual_deny": ["10.0.0.0/8"] }
EOF
rc=0
"${SECOPS}" fw apply --config "${CFG}" --policy "${WORKDIR}/bad.json" > "${WORKDIR}/bad.out" 2>&1 || rc=$?
[ "${rc}" -eq 3 ] && pass "阻断级冲突退出码 3" || warn "阻断级冲突退出码为 ${rc}（期望 3）"
grep -q "冲突" "${WORKDIR}/bad.out" && pass "拒绝理由清晰" || fail "拒绝理由不清晰"

# 审计链应记录以上动作
"${SECOPS}" audit verify --config "${CFG}" > "${WORKDIR}/audit.log" 2>&1 && pass "审计哈希链校验通过" || fail "审计链异常: $(cat "${WORKDIR}/audit.log")"

finish
