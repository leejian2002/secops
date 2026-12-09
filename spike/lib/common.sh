#!/usr/bin/env bash
# 公共库：所有 spike 脚本 source 本文件。只用 bash 内建 + 常见 coreutils，不假设装了别的工具。
set -euo pipefail

: "${SPIKE_KEEP:=0}"   # 1=保留临时目录，便于排障
PASS=0; FAIL=0; SKIP=0; WARN=0
SCRIPT_NAME="$(basename "${0%.sh}")"
WORKDIR="$(mktemp -d "/tmp/spike-${SCRIPT_NAME}.XXXXXX")"

if [ -t 1 ]; then
  C_R=$'\033[31m'; C_G=$'\033[32m'; C_Y=$'\033[33m'; C_B=$'\033[36m'; C_0=$'\033[0m'
else
  C_R=''; C_G=''; C_Y=''; C_B=''; C_0=''
fi

cleanup() {
  if [ "${SPIKE_KEEP}" = "1" ]; then
    echo "${C_Y}[keep]${C_0} 临时目录保留在 ${WORKDIR}"
  else
    rm -rf "${WORKDIR}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

pass() { PASS=$((PASS+1)); printf '%s[PASS]%s %s\n' "${C_G}" "${C_0}" "$*"; }
fail() { FAIL=$((FAIL+1)); printf '%s[FAIL]%s %s\n' "${C_R}" "${C_0}" "$*"; }
skip() { SKIP=$((SKIP+1)); printf '%s[SKIP]%s %s\n' "${C_B}" "${C_0}" "$*"; }
warn() { WARN=$((WARN+1)); printf '%s[WARN]%s %s\n' "${C_Y}" "${C_0}" "$*"; }

# need <cmd...>：全部存在才算满足；缺失时返回 1（由调用方决定 skip 还是 fail）
need() {
  local c missing=()
  for c in "$@"; do command -v "$c" >/dev/null 2>&1 || missing+=("$c"); done
  if [ ${#missing[@]} -gt 0 ]; then
    warn "缺少命令: ${missing[*]}"
    return 1
  fi
  return 0
}

is_root() { [ "$(id -u)" -eq 0 ]; }

require_root() {
  if ! is_root; then
    skip "$SCRIPT_NAME 需要 root（当前 uid=$(id -u)）"
    summary
    exit 0
  fi
}

# 时间戳：毫秒
now_ms() { date +%s%3N; }

# 断言：数值 a <= b
le() { [ "$1" -le "$2" ] 2>/dev/null; }

summary() {
  printf '\n%s== %s 汇总 ==%s\n' "${C_B}" "${SCRIPT_NAME}" "${C_0}"
  printf '  PASS=%d  FAIL=%d  WARN=%d  SKIP=%d\n' "${PASS}" "${FAIL}" "${WARN}" "${SKIP}"
  if [ "${FAIL}" -gt 0 ]; then
    printf '%s结论: 未通过（见上方 FAIL 项）%s\n' "${C_R}" "${C_0}"
    return 1
  fi
  printf '%s结论: 通过%s\n' "${C_G}" "${C_0}"
  return 0
}

# 结尾统一：脚本末尾调用 finish
finish() { summary; }

# 生成随机 CIDR 列表（用于集合规模测试），参数：数量 输出文件 前缀长度
gen_cidrs() {
  local n="$1" out="$2" bits="${3:-24}" i a b c
  : > "${out}"
  for ((i=0; i<n; i++)); do
    a=$(( (i / 65536) % 256 + 1 ))
    b=$(( (i / 256) % 256 ))
    c=$(( i % 256 ))
    printf '%d.%d.%d.0/%d\n' "$a" "$b" "$c" "$bits" >> "${out}"
  done
}
