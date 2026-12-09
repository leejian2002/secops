#!/usr/bin/env bash
# 04 黑白名单冲突检测：验证两个方向都能识别，且危险方向被阻断。
# 对应方案 §13 第 5 项（冲突算法与误封）。
source "$(dirname "$0")/lib/common.sh"

echo "${C_B}== 04 黑白名单冲突 ==${C_0}"
SECOPS="${SECOPS:-$(dirname "$0")/../secops/bin/secops}"
[ -x "${SECOPS}" ] || { skip "找不到 secops 二进制（先 make build）"; finish; exit 0; }

run() { # $1=allow内容 $2=deny内容 $3=期望blocking(true/false) $4=说明
  printf '%s\n' "$1" > "${WORKDIR}/a.txt"
  printf '%s\n' "$2" > "${WORKDIR}/d.txt"
  out="$("${SECOPS}" net conflict --allow-file "${WORKDIR}/a.txt" --deny-file "${WORKDIR}/d.txt" --json 2>&1 || true)"
  blk="$(printf '%s' "${out}" | grep -o '"blocking": *[a-z]*' | awk '{print $2}')"
  if [ "${blk}" = "$3" ]; then
    pass "$4（blocking=${blk}）"
  else
    fail "$4：期望 blocking=$3，实际 ${blk:-解析失败} -> ${out}"
  fi
  # 是否以退出码 3 表示阻断
  if [ "$3" = "true" ]; then
    rc=0
    "${SECOPS}" net conflict --allow-file "${WORKDIR}/a.txt" --deny-file "${WORKDIR}/d.txt" >/dev/null 2>&1 || rc=$?
    [ "${rc}" -eq 3 ] && pass "$4：退出码 3（可被脚本/CI 捕获）" || fail "$4：阻断场景退出码为 ${rc}"
  fi
}

run "10.1.2.3/32" "10.0.0.0/8" true  "黑名单盖住白名单（最危险）"
run "10.0.0.0/8" "10.1.2.3/32" false "白名单盖住黑名单（抑制并记账）"
run "203.0.113.7/32" "198.51.100.0/24" false "完全不相干"
run "2001:db8::1/128" "2001:db8::/32" true "IPv6 黑名单盖白名单"
run "10.0.0.0/8" "10.0.0.0/8" true "完全相同条目"
run "0.0.0.0/0" "45.0.0.1/32" false "白名单为 /0（等价于放行全网，需 UI 强提示）"

# 边界：非法输入必须报错而不是静默忽略
printf 'not-an-ip\n' > "${WORKDIR}/bad.txt"
if "${SECOPS}" net conflict --allow-file "${WORKDIR}/bad.txt" --deny-file "${WORKDIR}/bad.txt" >/dev/null 2>&1; then
  fail "非法地址被静默接受"
else
  pass "非法地址导致显式报错"
fi

finish
