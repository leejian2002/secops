#!/usr/bin/env bash
# 01 nft 共存与原子性：验证"独立表 + delete/create 同事务 + 不改默认策略"。
# 对应方案 §13 第 2 项。
source "$(dirname "$0")/lib/common.sh"
require_root

echo "${C_B}== 01 nft 共存与原子性 ==${C_0}"
need nft || { skip "无 nft"; finish; exit 0; }

TBL="secops_spike_$$"
BASE_BEFORE="$(nft list tables | sort)"

mk() { # $1=额外内容
  cat <<EOF
table inet ${TBL} {
  set allow4 { type ipv4_addr; flags interval; auto-merge; elements = { 203.0.113.7/32 } }
  set deny4  { type ipv4_addr; flags interval; auto-merge; elements = { 198.51.100.0/24 } }
  chain ingress_allow { type filter hook input priority -200; policy accept;
    iif lo accept
    ip saddr @allow4 accept
  }
  chain ingress_deny { type filter hook input priority -100; policy accept;
    ip saddr @deny4 counter drop
  }
  $1
}
EOF
}

# A. 建表
if mk "" | nft -f - 2>/tmp/nft1.err; then pass "建表成功（inet ${TBL}）"; else fail "建表失败: $(cat /tmp/nft1.err)"; finish; exit 1; fi

# B. 默认策略未被改变（policy accept 必须是 accept，hook 只在我们自己的链里）
if nft list table inet "${TBL}" | grep -q "priority -200" && nft list table inet "${TBL}" | grep -q "priority -100"; then
  pass "两条链优先级符合 allow(-200) 先于 deny(-100)"
else
  fail "链优先级不符合预期"
fi

# C. 原子替换：delete + create 放在同一输入里，失败不应留下半张表
if { echo "delete table inet ${TBL}"; mk ""; } | nft -f - 2>/tmp/nft2.err; then
  pass "delete+create 同事务原子替换成功"
else
  fail "原子替换失败: $(cat /tmp/nft2.err)"
fi

# D. 故意给一条非法规则：整个事务必须回滚（表应仍然存在且内容不变）
before_cnt="$(nft -j list table inet "${TBL}" 2>/dev/null | grep -o '"drop"' | wc -l || true)"
if { echo "delete table inet ${TBL}"; mk 'ip saddr 999.999.999.999 counter drop'; } | nft -f - 2>/tmp/nft3.err; then
  fail "非法规则竟然被接受（说明 nft 版本过旧或语法未生效）"
else
  after_cnt="$(nft -j list table inet "${TBL}" 2>/dev/null | grep -o '"drop"' | wc -l || true)"
  if [ "${before_cnt}" = "${after_cnt}" ]; then
    pass "非法规则使整个事务失败，旧表未被破坏（原子性成立）"
  else
    fail "事务失败但表被破坏（原子性不成立）"
  fi
fi

# E. 其它管理器的表数量不变
BASE_AFTER="$(nft list tables | grep -v "inet ${TBL}" | sort)"
if [ "${BASE_BEFORE}" = "${BASE_AFTER}" ]; then
  pass "既有表集合未变化（未接管系统默认策略）"
else
  warn "既有表发生变化，请人工确认是否被别的工具改动"
fi

# F. 清理
nft delete table inet "${TBL}" 2>/dev/null || true
nft list tables | grep -q "inet ${TBL}" && fail "测试表未清理" || pass "测试表已清理"

finish
