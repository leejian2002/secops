#!/usr/bin/env bash
# 11 Docker 容器端口治理：验证 forward 链（priority -10）能看见并丢弃"本该进 input 却走了 forward"的流量。
#
# 为什么单独一项：-p 8080:80 的报文经 nat PREROUTING DNAT 后走 forward，
# 只做 input 链的防火墙看不到它 —— 这是最容易产生"已防护"错觉的地方。
# 对应方案 §6 FR-25。
#
# 用法：sudo ./11-docker-forward.sh
# 非 root 时：A 段（渲染校验）仍会跑，B/C 段自动跳过。
source "$(dirname "$0")/lib/common.sh"

echo "${C_B}== 11 Docker forward 治理 ==${C_0}"
SECOPS="${SECOPS:-$(dirname "$0")/../secops/bin/secops}"

ROOT=0
is_root && ROOT=1

# ---------- A. 渲染层：forward 链必须存在且优先级为 -10 ----------
if [ -x "${SECOPS}" ]; then
  cat > "${WORKDIR}/pol.json" <<JSON
{"allow":["203.0.113.7/32"],"manual_deny":["45.0.0.1/32"],
 "allow_ports":[{"port":22}],
 "docker":{"enabled":true,"ifaces":["docker0"],"egress_deny":true}}
JSON
  if "${SECOPS}" fw plan -root "${WORKDIR}" --policy "${WORKDIR}/pol.json" > "${WORKDIR}/plan.txt" 2>&1; then
    pass "plan 渲染成功（含 docker 段）"
  else
    fail "plan 失败: $(head -3 "${WORKDIR}/plan.txt")"
  fi
  grep -q "hook forward priority -10" "${WORKDIR}/plan.txt" \
    && pass "forward 链使用 priority -10（早于 Docker 的 priority 0）" \
    || fail "forward 链缺少 priority -10"
  if grep -q "oifname" "${WORKDIR}/plan.txt" && grep -q "iifname" "${WORKDIR}/plan.txt"; then
    pass "入向用 oifname、出向用 iifname 区分容器网桥"
  else
    fail "网桥匹配方向写错（入向必须 oifname）"
  fi
  if awk '/chain fwd_out/,/^  }/' "${WORKDIR}/plan.txt" | grep -q "! @allow4"; then
    fail "fwd_out 里出现白名单丢弃：容器会断网"
  else
    pass "出向链未做白名单（容器可正常出网）"
  fi
  # 端口守卫必须早于白名单链
  pg=$(grep -n "chain ingress_port_guard" "${WORKDIR}/plan.txt" | head -1 | cut -d: -f1 || true)
  al=$(grep -n "chain ingress_allow" "${WORKDIR}/plan.txt" | head -1 | cut -d: -f1 || true)
  if [ -n "${pg}" ] && [ -n "${al}" ] && [ "${pg}" -lt "${al}" ]; then
    pass "端口守卫链排在白名单链之前（全局 allow 绕不过端口限制）"
  else
    fail "端口守卫链缺失或顺序错误"
  fi
else
  skip "无 secops 二进制，跳过渲染校验"
fi

# ---------- B. 内核层：forward 链真实生效 ----------
if [ "${ROOT}" -eq 1 ]; then
  if need nft; then
    TBL="s11_$$"
    cleanup() { nft delete table inet "${TBL}" 2>/dev/null; }
    trap cleanup EXIT

    if nft add table inet "${TBL}" 2>/dev/null; then
      if nft "add chain inet ${TBL} fi { type filter hook forward priority -10; policy accept; }" 2>/dev/null; then
        pass "可在 forward -10 建立独立链（不与 Docker 的 priority 0 冲突）"
        nft "add rule inet ${TBL} fi oifname \"nosuchbr\" counter drop" 2>/dev/null
        if nft -j list chain inet "${TBL}" fi > "${WORKDIR}/chain.json" 2>/dev/null; then
          grep -q '"counter"' "${WORKDIR}/chain.json" \
            && pass "规则已挂到 forward hook 且带 counter（命中可观测）" \
            || warn "规则存在但未见 counter 输出"
        else
          fail "无法读取 forward 链"
        fi
      else
        fail "无法建立 forward -10 链（内核或权限问题）"
      fi
    else
      fail "无法建表 inet ${TBL}"
    fi
  fi
else
  skip "非 root：跳过内核 forward 链验证（sudo 重跑可覆盖）"
fi

# ---------- C. 真实容器：发布端口必须能被识别 ----------
if need docker && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  docker ps --format '{{.Names}}	{{.Ports}}' > "${WORKDIR}/ps.txt" 2>/dev/null
  if [ -s "${WORKDIR}/ps.txt" ]; then
    if grep -q "0.0.0.0:" "${WORKDIR}/ps.txt"; then
      warn "有容器端口绑定 0.0.0.0 —— 这些端口由 DNAT 直接放行，必须靠 docker 段/改绑 127.0.0.1 才管得住"
    else
      pass "现有容器未发现 0.0.0.0 发布端口"
    fi
    if [ -x "${SECOPS}" ]; then
      "${SECOPS}" env -root "${WORKDIR}" 2>/dev/null | grep -q '"installed": *true' \
        && pass "secops env 能识别 docker" || warn "secops env 未识别 docker（检查 PATH/权限）"
    fi
  else
    skip "无运行容器，端口映射检查跳过"
  fi
else
  skip "docker 不可用（未安装或守护进程不可达），跳过容器实测"
fi

finish
