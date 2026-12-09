#!/usr/bin/env bash
# 00 前置体检：判断这台机器能不能做本方案的"目标机"。
# 对应方案 §13 第 1 项：环境与共存基线。
source "$(dirname "$0")/lib/common.sh"

echo "${C_B}== 00 前置体检 ==${C_0}"

# 1) 发行版 / 内核
if [ -r /etc/os-release ]; then
  . /etc/os-release
  pass "发行版: ${PRETTY_NAME:-unknown}"
else
  warn "/etc/os-release 不存在，无法判断发行版"
fi
pass "内核: $(uname -r)"

# 2) nftables / ipset 版本（决定集合语法与 auto-merge 能力）
if need nft; then
  v="$(nft --version 2>/dev/null || true)"
  pass "nft: ${v}"
  if nft list tables >/dev/null 2>&1; then
    pass "nft 可读内核表（权限正常）"
  else
    warn "nft 读表失败（通常是非 root 或缺 CAP_NET_ADMIN）"
  fi
else
  fail "缺 nft：网络侧方案无法执行（需先装 nftables）"
fi
if need ipset; then pass "ipset: $(ipset --version 2>&1 | head -1)"; else warn "无 ipset（本方案以 nft 为主，可接受）"; fi

# 3) 既有防火墙管理器：共存是最大风险点（不要同时写同一张表）
for svc in ufw firewalld nftables; do
  if systemctl is-active --quiet "$svc" 2>/dev/null; then
    warn "${svc} 处于 active：secops 只写独立表 inet secops，仍建议先确认不冲突"
  fi
done
command -v iptables >/dev/null 2>&1 && pass "iptables-legacy/nft 桥接存在（老脚本兼容性更好）" || warn "无 iptables"

# 4) ClamAV：内存是硬门槛（clamd 仅加载引擎约 1.2GiB）
if need clamdscan; then pass "clamdscan: $(clamdscan --version | head -1)"; else warn "无 clamdscan（FR-01 未满足）"; fi
if [ -S /var/run/clamav/clamd.ctl ] || [ -S /run/clamav/clamd.ctl ]; then
  pass "clamd socket 存在"
else
  warn "clamd socket 不存在：只能走 clamscan（冷启动慢、无守护）"
fi
mem_mb=$(( $(awk '/MemTotal/{print $2}' /proc/meminfo) / 1024 ))
if [ "${mem_mb}" -ge 3800 ]; then
  pass "内存 ${mem_mb}MiB ≥ 3.8GiB（clamd + 规则 + 业务可共存）"
elif [ "${mem_mb}" -ge 3000 ]; then
  warn "内存 ${mem_mb}MiB 处于临界（官方建议 3GiB 起，4GiB 更稳），需限流扫描"
else
  fail "内存 ${mem_mb}MiB 不足 3GiB：不建议在本机跑 clamd"
fi

# 5) fail2ban 版本碎片化检查（0.11.x / 1.0.2 / 1.1.x 参数有差异）
if need fail2ban-client; then
  pass "fail2ban: $(fail2ban-client --version 2>&1 | head -1)"
 else
  warn "无 fail2ban-client（FR-16 未满足）"
fi

# 6) 磁盘与日志留存（网安法要求日志≥6 个月）
avail_gb=$(df -Pk /var | awk 'NR==2{printf "%.1f", $4/1048576}')
pass "可用磁盘 ${avail_gb}GB（全盘扫描与隔离区需要余量）"

# 7) 关键目录可写性
for d in /var/lib /run; do
  if [ -w "$d" ]; then pass "$d 可写"; else warn "$d 不可写（需 root）"; fi
done

finish
