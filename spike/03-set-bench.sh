#!/usr/bin/env bash
# 03 集合规模基准：多少条 IP 会让 nft -f 加载变慢 / 让内核内存吃紧。
# 对应方案 §13 第 4 项。默认测 1k / 10k / 50k，可用 SIZES 覆盖。
source "$(dirname "$0")/lib/common.sh"
require_root
need nft || { skip "无 nft"; finish; exit 0; }

echo "${C_B}== 03 集合规模基准 ==${C_0}"
SIZES="${SIZES:-1000 10000 50000}"

printf '%8s %10s %10s %12s\n' "条目数" "加载(ms)" "查询(ms)" "内核增量(KB)"
mem_before=$(awk '/^Slab|^SReclaimable/{next} /MemFree|SUnreclaim/{next} {next} END{}' /proc/meminfo 2>/dev/null; true)
mem_before=$(grep -E '^(Slab|SUnreclaim)' /proc/meminfo | awk '{s+=$2} END{print s}')
worst=0

for n in ${SIZES}; do
  TBL="secops_bench_${n}_$$"
  gen_cidrs "${n}" "${WORKDIR}/ips.txt" 32
  cat > "${WORKDIR}/bench.nft" <<EOF
table inet ${TBL} {
  set intel4 { type ipv4_addr; flags interval; auto-merge;
    elements = {
$(sed 's/^/      /' "${WORKDIR}/ips.txt" | sed '$!s/$/,/')
    }
  }
  chain c { type filter hook input priority -100; policy accept;
    ip saddr @intel4 counter drop
  }
}
EOF
  t0=$(now_ms)
  if ! nft -f "${WORKDIR}/bench.nft" 2>"${WORKDIR}/err"; then
    fail "加载 ${n} 条失败: $(cat "${WORKDIR}/err")"
    continue
  fi
  t1=$(now_ms)
  nft list table inet "${TBL}" > "${WORKDIR}/dump.txt" 2>/dev/null
  t2=$(now_ms)
  mem_after=$(grep -E '^(Slab|SUnreclaim)' /proc/meminfo | awk '{s+=$2} END{print s}')
  dmem=$(( (mem_after - mem_before) ))
  printf '%8d %10d %10d %12d\n' "${n}" "$((t1-t0))" "$((t2-t1))" "${dmem}"
  [ "$((t1-t0))" -gt "${worst}" ] && worst=$((t1-t0))
  nft delete table inet "${TBL}" 2>/dev/null || true
done

# 通过标准（经验值，按 v0.2 目标机 4C8G 设定）
if [ "${worst}" -le 3000 ]; then
  pass "最慢一次加载 ${worst}ms ≤ 3s：集合可整表重建"
elif [ "${worst}" -le 10000 ]; then
  warn "最慢 ${worst}ms：建议改为增量 diff 写入（v0.2 计划）"
else
  fail "最慢 ${worst}ms：必须先实现增量写入，否则 apply 会长时间阻塞"
fi

if need ipset; then
  pass "存在 ipset，可作对照实现（本方案默认 nft）"
fi

finish
