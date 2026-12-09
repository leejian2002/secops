#!/usr/bin/env bash
# 06 三引擎检出对比（ClamAV / YARA / LMD）。
# 对应方案 §13 第 7 项：ClamAV 对 Linux 侧真实威胁检出率极低（LMD 基准 17.4%），必须叠加。
#
# 重要：本脚本不生成、不下载、不分发任何恶意样本。
#   · 有真实样本请用 --samples /path 传入（自行隔离、勿提交到仓库）
#   · 无样本时只用 EICAR 行业标准测试串 + 干净文件跑通链路（只能验"能不能扫"，验不了"检出率"）
source "$(dirname "$0")/lib/common.sh"

SAMPLES=""
while [ $# -gt 0 ]; do
  case "$1" in
    --samples) SAMPLES="$2"; shift 2 ;;
    *) echo "未知参数 $1"; exit 2 ;;
  esac
done

echo "${C_B}== 06 引擎检出对比 ==${C_0}"
DIR="${WORKDIR}/scan"
mkdir -p "${DIR}"
printf 'hello\nthis is a clean file\n' > "${DIR}/clean1.txt"
printf '#!/bin/sh\necho ok\n' > "${DIR}/clean2.sh"

if [ -n "${SAMPLES}" ]; then
  [ -d "${SAMPLES}" ] || { fail "样本目录不存在: ${SAMPLES}"; finish; exit 1; }
  cp -r "${SAMPLES}/." "${DIR}/" 2>/dev/null || true
  pass "已载入真实样本目录（数量 $(find "${DIR}" -type f | wc -l)）"
else
  # EICAR 标准测试串（反病毒行业通用，非恶意代码），拆开拼接避免被本文件自身触发
  e1='X5O!P%@AP[4\PZX54(P^)7CC)7}'
  e2='$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
  printf '%s%s\n' "${e1}" "${e2}" > "${DIR}/eicar.txt"
  warn "未提供 --samples：仅用 EICAR 测试串验链路，检出率数据需要在有样本的主机上跑"
  SAMPLES_KIND="eicar"
fi

check() { # $1=引擎名 $2=命令 $3=判定正则 $4=耗时
  if [ "$4" -ge 0 ]; then
    if printf '%s' "$2" | grep -Eq "$3"; then pass "$1 检出（耗时 $4ms）"; else fail "$1 未检出（耗时 $4ms）"; fi
  else
    skip "$1 不可用"
  fi
}

# ---- ClamAV ----
if need clamscan; then
  t0=$(now_ms); out="$(clamscan -r --no-summary "${DIR}" 2>&1 || true)"; t1=$(now_ms)
  check "ClamAV(clamscan)" "${out}" "FOUND" "$((t1-t0))"
  if need clamdscan && [ -S /var/run/clamav/clamd.ctl -o -S /run/clamav/clamd.ctl ]; then
    t0=$(now_ms); out="$(clamdscan --fdpass --no-summary "${DIR}" 2>&1 || true)"; t1=$(now_ms)
    check "ClamAV(clamdscan)" "${out}" "FOUND" "$((t1-t0))"
    printf '  clamd 内存占用: %s\n' "$(ps -o rss= -C clamd 2>/dev/null | awk '{printf "%.0fMiB", $1/1024}' || echo 'N/A')"
  fi
else
  skip "无 clamscan"
fi

# ---- YARA（webshell 规则是 Linux 侧主力）----
if need yara; then
  cat > "${WORKDIR}/ws.yar" <<'YAR'
rule EICAR_Test {
  meta: author = "spike"
  strings: $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
  condition: $a
}
YAR
  t0=$(now_ms); out="$(yara -r "${WORKDIR}/ws.yar" "${DIR}" 2>&1 || true)"; t1=$(now_ms)
  check "YARA" "${out}" "EICAR_Test" "$((t1-t0))"
else
  skip "无 yara（Debian: apt install yara）"
fi

# ---- LMD（Linux Malware Detect）----
if [ -x /usr/local/maldetect/maldet ]; then
  t0=$(now_ms); out="$(/usr/local/maldetect/maldet -a "${DIR}" 2>&1 || true)"; t1=$(now_ms)
  check "LMD" "${out}" "hit\(s\)|malware" "$((t1-t0))"
else
  skip "未安装 LMD（需手动安装并签署其许可）"
fi

echo
echo "  提示：真实检出率必须用真实样本集（建议 ≥500 个 Linux 侧样本）在隔离环境测，"
echo "        EICAR 只能证明引擎通了。方案 §5.1 的结论是：ClamAV + YARA + LMD 加权才够用。"

finish
