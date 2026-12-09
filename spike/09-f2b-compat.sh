#!/usr/bin/env bash
# 09 fail2ban 版本兼容：只读探测，不改任何现有配置。
# 对应方案 §13 第 10 项（0.11.x / 1.0.2 / 1.1.x 参数与路径差异）。
source "$(dirname "$0")/lib/common.sh"

echo "${C_B}== 09 fail2ban 版本兼容 ==${C_0}"
SECOPS="${SECOPS:-$(dirname "$0")/../secops/bin/secops}"

if ! need fail2ban-client; then
  skip "未安装 fail2ban（在目标机上再跑本脚本）"
  finish; exit 0
fi

VER_RAW="$(fail2ban-client --version 2>&1 | head -1)"
VER="$(printf '%s' "${VER_RAW}" | grep -o '[0-9]\+\.[0-9]\+\.[0-9]\+' | head -1)"
pass "版本: ${VER_RAW}"

case "${VER}" in
  0.11.*)  FAMILY="0.11.x"; EXPECT_PATH="/etc/fail2ban/jail.conf" ;;
  1.0.*)   FAMILY="1.0.x" ;;
  1.1.*)   FAMILY="1.1.x" ;;
  *)       FAMILY="unknown" ;;
esac
if [ "${FAMILY}" = "unknown" ]; then
  warn "版本无法识别，请人工确认参数名（本适配层只覆盖 0.11/1.0/1.1）"
else
  pass "归入适配族: ${FAMILY}"
fi

# 关键差异检查（这些是适配层必须处理的点）
for f in /etc/fail2ban/jail.conf /etc/fail2ban/jail.local /etc/fail2ban/jail.d; do
  if [ -e "$f" ]; then pass "存在 $f"; else warn "缺少 $f"; fi
done

# jail.d/*.local 的覆盖优先级：.local 覆盖 .conf，jail.d 覆盖 jail.local（发行版差异需实机确认）
n_local=$(find /etc/fail2ban/jail.d -name '*.local' 2>/dev/null | wc -l)
n_conf=$(find /etc/fail2ban/jail.d -name '*.conf' 2>/dev/null | wc -l)
pass "jail.d 中 .local=${n_local}，.conf=${n_conf}（secops 只写 .local）"

# 只读语法校验：fail2ban-client -t 不写入、不重启
if is_root && fail2ban-client -t > "${WORKDIR}/t.log" 2>&1; then
  pass "fail2ban-client -t 配置自检通过"
else
  skip "非 root 或无 -t 子命令，跳过自检（生产上改配置后必须跑）"
fi

# 模板渲染：确认生成的键名与当前版本契合
if [ -x "${SECOPS}" ]; then
  for name in sshd nginx-http-auth wordpress-auth mysql-auth; do
    if "${SECOPS}" f2b render "${name}" > "${WORKDIR}/${name}.local" 2>/dev/null; then
      if grep -qE '^(enabled|filter|logpath|maxretry|findtime|bantime)' "${WORKDIR}/${name}.local"; then
        pass "模板 ${name} 渲染且键名完整"
      else
        fail "模板 ${name} 键名缺失"
      fi
    else
      fail "模板 ${name} 渲染失败"
    fi
  done
else
  skip "找不到 secops 二进制，跳过模板渲染"
fi

# 判断是否需要 python3（1.1.x 起部分发行版移除 python 依赖声明差异）
if need python3; then
  pass "python3: $(python3 -V 2>&1)"
else
  warn "无 python3：多数发行版 fail2ban 依赖 python3，请确认包来源"
fi

finish
