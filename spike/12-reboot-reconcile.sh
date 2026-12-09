#!/usr/bin/env bash
# 12 重启/被清空后的自愈：nft 规则不跨 reboot 持久化，必须验证"表没了还能自己回来"。
#
# 模拟 reboot 最可靠的方式是在同一个内核里删掉表（reboot 的效果就是表全没了）。
# 对应方案 §5.4 与 FR-25 的运维前提。
#
# 用法：sudo ./12-reboot-reconcile.sh
source "$(dirname "$0")/lib/common.sh"

echo "${C_B}== 12 重启自愈 ==${C_0}"
SECOPS="${SECOPS:-$(dirname "$0")/../secops/bin/secops}"
[ -x "${SECOPS}" ] || { skip "找不到 secops 二进制"; finish; exit 0; }
need nft || { skip "无 nft"; finish; exit 0; }
ROOT=0
is_root && ROOT=1
if [ "${ROOT}" != "1" ]; then skip "需要 root 才能真正删表/恢复（sudo 重跑）"; finish; exit 0; fi

TBL="s12_$$"
CFG="${WORKDIR}/config.json"
# 用仓库自带样例配置，只替换表名，避免手写 schema 漂移
SAMPLE="$(dirname "$0")/../secops/etc/config.json"
[ -f "${SAMPLE}" ] || { skip "找不到样例配置 ${SAMPLE}"; finish; exit 0; }
sed "s/\"table\": \"secops\"/\"table\": \"${TBL}\"/" "${SAMPLE}" > "${CFG}"
cat > "${WORKDIR}/pol.json" <<JSON
{"table":"${TBL}","allow":["203.0.113.7/32"],"manual_deny":["45.0.0.1/32"],
 "allow_ports":[{"port":22}],"docker":{"enabled":false,"ifaces":["docker0"]}}
JSON

cleanup() { nft delete table inet "${TBL}" 2>/dev/null; }
trap cleanup EXIT

# A. 应用（--no-guard 省掉确认窗口），应落盘 active.nft
if "${SECOPS}" fw apply -config "${CFG}" --policy "${WORKDIR}/pol.json" --no-guard > "${WORKDIR}/apply.json" 2>&1; then
  pass "apply 成功"
else
  fail "apply 失败: $(head -3 "${WORKDIR}/apply.json")"; finish; exit 0
fi
if [ -s "${WORKDIR}/root/active.nft" ]; then
  pass "已落盘 active.nft（重启后的恢复源）"
else
  fail "未生成 active.nft：reboot 后将无法自愈"
fi
"${SECOPS}" fw reconcile -config "${CFG}" > "${WORKDIR}/c0.json" 2>/dev/null || true
grep -q '"active_ruleset_available": true' "${WORKDIR}/c0.json" \
  && pass "reconcile 能识别可恢复规则" || warn "reconcile 未识别 active.nft（检查 StateDir）"

# B. 模拟 reboot：把表整个删掉
nft delete table inet "${TBL}" 2>/dev/null && pass "已删除表（等价 reboot 后的空状态）" || fail "删表失败"
"${SECOPS}" fw reconcile -config "${CFG}" > "${WORKDIR}/c1.json" 2>&1
grep -q '"table_present": false' "${WORKDIR}/c1.json" && pass "reconcile 正确报告表缺失" || fail "未检测到表缺失"

# C. 自愈
if "${SECOPS}" fw reconcile -config "${CFG}" --boot > "${WORKDIR}/boot.json" 2>&1; then
  grep -q '"restored": true' "${WORKDIR}/boot.json" && pass "Boot 自愈恢复成功" || fail "Boot 未报告恢复: $(cat "${WORKDIR}/boot.json")"
else
  fail "Boot 自愈失败: $(cat "${WORKDIR}/boot.json")"
fi
if nft list table inet "${TBL}" >/dev/null 2>&1; then
  pass "表已重新生效"
  # 关键：端口守卫与 forward 链必须一起回来，不能只回来一半
  nft list table inet "${TBL}" | grep -q "ingress_port_guard" && pass "端口守卫链已恢复" || fail "端口守卫链丢失"
  nft list table inet "${TBL}" | grep -q "hook input priority -300" && pass "优先级 -300 保持" || fail "优先级被改"
else
  fail "恢复后表仍不存在"
fi
# 恢复必须是幂等的：再跑一次不应报错
"${SECOPS}" fw reconcile -config "${CFG}" --boot > "${WORKDIR}/boot2.json" 2>&1 \
  && pass "重复 reconcile 幂等（表已存在时只是同步）" || fail "重复 reconcile 报错"

# D. 审计留痕
grep -q "reconcile.restore" "${WORKDIR}/root/audit.jsonl" 2>/dev/null \
  && pass "恢复动作已写审计（可追溯是谁在何时恢复）" || warn "未见 reconcile.restore 审计记录"

finish
