#!/usr/bin/env bash
# 05 增量扫描基线：验证"10 分钟窗口内变动文件"的捕获方式（mtime vs ctime）。
# 对应方案 §13 第 6 项。结论会决定 AV 增量扫描用什么做游标。
source "$(dirname "$0")/lib/common.sh"

echo "${C_B}== 05 增量扫描（mtime / ctime）==${C_0}"
ROOT="${WORKDIR}/tree"
mkdir -p "${ROOT}/sub1" "${ROOT}/sub2"
# 造 200 个文件
for i in $(seq 1 200); do
  case $((i % 3)) in
    0) d="${ROOT}/sub1" ;;
    1) d="${ROOT}/sub2" ;;
    *) d="${ROOT}" ;;
  esac
  : > "${d}/f${i}.txt"
done
sleep 1
touch "${WORKDIR}/marker"

# 20 个文件被写入（mtime+ctime 都变）
for i in $(seq 1 20); do echo "x" >> "${ROOT}/f${i}.txt" 2>/dev/null || true; done
# 5 个文件只被 chmod（只有 ctime 变，mtime 不变）—— 这是"藏木马改权限"的典型痕迹
for i in 21 22 23 24 25; do chmod 600 "${ROOT}/f${i}.txt"; done
# 5 个文件被 touch -a（只动 atime）
for i in 26 27 28 29 30; do touch -a "${ROOT}/f${i}.txt"; done

newer_m=$(find "${ROOT}" -type f -newer "${WORKDIR}/marker" | wc -l)
newer_c=$(find "${ROOT}" -type f -cnewer "${WORKDIR}/marker" | wc -l)

printf '  mtime 变动文件: %s\n  ctime 变动文件: %s\n' "${newer_m}" "${newer_c}"

[ "${newer_m}" -ge 20 ] && pass "mtime 游标能发现内容写入（${newer_m} ≥ 20）" || fail "mtime 游标漏掉了内容写入"
if [ "${newer_c}" -gt "${newer_m}" ]; then
  pass "ctime 游标额外捕获了 chmod 类改动（${newer_c} > ${newer_m}）→ 增量扫描应用 ctime"
else
  warn "ctime 与 mtime 计数相同，请在目标文件系统上复核（overlayfs/NFS 行为可能不同）"
fi

# 性能：单目录 20 万文件的 find 耗时（判断 10 分钟一轮是否可行）
mkdir -p "${WORKDIR}/many"
for i in $(seq 1 200000); do : > "${WORKDIR}/many/x${i}"; done
t0=$(now_ms)
find "${WORKDIR}/many" -type f -cnewer "${WORKDIR}/marker" >/dev/null
t1=$(now_ms)
printf '  20 万文件 find -cnewer 耗时: %sms\n' "$((t1-t0))"
[ "$((t1-t0))" -lt 10000 ] && pass "20 万文件 < 10s，10 分钟一轮可行" || warn "全盘 find 太慢，需改用 fanotify/inotify 事件队列"

finish
