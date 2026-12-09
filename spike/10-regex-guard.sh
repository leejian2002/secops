#!/usr/bin/env bash
# 10 AI/自定义规则闸门：任何新 filter 上线前必须"干跑命中>0"，否则就是白跑。
# 对应方案 §13 第 10 项与 §5.3 的规则工厂纪律。
source "$(dirname "$0")/lib/common.sh"

echo "${C_B}== 10 regex 干跑闸门 ==${C_0}"
SECOPS="${SECOPS:-$(dirname "$0")/../secops/bin/secops}"
[ -x "${SECOPS}" ] || { skip "找不到 secops 二进制"; finish; exit 0; }
need fail2ban-regex || { skip "无 fail2ban-regex（fail2ban 未装或不在 PATH）"; finish; exit 0; }

cat > "${WORKDIR}/auth.log" <<'LOG'
Nov 14 10:01:01 host sshd[1111]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2
Nov 14 10:01:05 host sshd[1112]: Failed password for root from 198.51.100.7 port 51235 ssh2
Nov 14 10:01:11 host sshd[1113]: Invalid user test from 45.0.0.9 port 51236
Nov 14 10:01:11 host sshd[1113]: Failed password for invalid user test from 45.0.0.9 port 51236 ssh2
Nov 14 10:01:20 host sshd[1114]: Accepted password for deploy from 203.0.113.7 port 51237 ssh2
LOG

# 正例：sshd filter 应命中失败登录（成功登录不应计入）
if "${SECOPS}" f2b dryrun --log "${WORKDIR}/auth.log" --filter sshd > "${WORKDIR}/pos.json" 2>&1; then
  matched="$(grep -o '"matched": *[0-9]*' "${WORKDIR}/pos.json" | grep -o '[0-9]*$' || echo 0)"
  if [ "${matched}" -ge 3 ]; then
    pass "sshd filter 命中 ${matched} 条（≥3，含 invalid user 场景）"
  else
    fail "sshd filter 只命中 ${matched} 条，规则或日志格式不匹配"
  fi
else
  fail "干跑执行失败: $(cat "${WORKDIR}/pos.json")"
fi

# 负例：拿无关 filter 跑同一份日志，必须 0 命中且返回非 0（禁止"看起来能跑"就上线）
rc=0
"${SECOPS}" f2b dryrun --log "${WORKDIR}/auth.log" --filter nginx-botsearch > "${WORKDIR}/neg.json" 2>&1 || rc=$?
matched_neg="$(grep -o '"matched": *[0-9]*' "${WORKDIR}/neg.json" | grep -o '[0-9]*$' || echo 0)"
if [ "${rc}" -eq 3 ] && [ "${matched_neg}" = "0" ]; then
  pass "负例被正确拒绝（0 命中 + 退出码 3）"
else
  fail "负例未被拒绝：rc=${rc} matched=${matched_neg}"
fi

# 日志缺失场景：必须报错而不是静默 0
if "${SECOPS}" f2b dryrun --log "${WORKDIR}/no-such.log" --filter sshd >/dev/null 2>&1; then
  fail "日志不存在却返回成功"
else
  pass "日志不存在时显式失败"
fi

echo
echo "  上线流程（AI 生成的规则同样适用）："
echo "    1) 干跑命中>0 → 2) 影子期只 log 不 ban 24h → 3) 人工审核 → 4) 灰度 1 台 → 5) 全量"

finish
