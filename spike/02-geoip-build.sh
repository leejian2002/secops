#!/usr/bin/env bash
# 02 GeoIP CSV → nft 集合：验证转换耗时、条数上限、nft 语法可接受性。
# 对应方案 §13 第 3 项（GeoIP 数据源与精度）。
# 用法: ./02-geoip-build.sh [--csv /path/dbip-city-lite.csv] [--country CN]
source "$(dirname "$0")/lib/common.sh"

CSV=""; COUNTRY="CN"
while [ $# -gt 0 ]; do
  case "$1" in
    --csv) CSV="$2"; shift 2 ;;
    --country) COUNTRY="$2"; shift 2 ;;
    *) echo "未知参数 $1"; exit 2 ;;
  esac
done

echo "${C_B}== 02 GeoIP 转换 ==${C_0}"
SECOPS="${SECOPS:-$(dirname "$0")/../secops/bin/secops}"
[ -x "${SECOPS}" ] || { skip "找不到 secops 二进制（先 make build）"; finish; exit 0; }

if [ -z "${CSV}" ]; then
  "${SECOPS}" geo sample --out "${WORKDIR}/sample.csv" >/dev/null
  CSV="${WORKDIR}/sample.csv"
  warn "未提供真实 CSV，使用内置合成样本（只验链路，不验精度）"
  SKIP_REAL=1
else
  SKIP_REAL=0
  pass "使用真实数据: ${CSV} ($(du -h "${CSV}" | cut -f1))"
fi

start=$(now_ms)
if "${SECOPS}" geo build --csv "${CSV}" --country "${COUNTRY}" --key "spike" --out "${WORKDIR}/elements.txt" > "${WORKDIR}/build.json" 2>"${WORKDIR}/build.err"; then
  end=$(now_ms); cost=$((end-start))
  pass "转换成功，耗时 ${cost}ms"
else
  fail "转换失败: $(cat "${WORKDIR}/build.err")"; finish; exit 1
fi
matched=$(grep -o '"matched_rows": *[0-9]*' "${WORKDIR}/build.json" | grep -o '[0-9]*$' || echo 0)
prefixes=$(grep -o '"prefixes": *[0-9]*' "${WORKDIR}/build.json" | grep -o '[0-9]*$' || echo 0)
pass "匹配行 ${matched}，生成前缀 ${prefixes}"

# 通过标准：真实数据（DB-IP City Lite 全量）CN 应远小于 500k 前缀、耗时 < 120s
if [ "${SKIP_REAL}" = "0" ]; then
  [ "${cost}" -lt 120000 ] && pass "耗时 ${cost}ms < 120s" || fail "耗时 ${cost}ms 超出 120s，需要改为增量更新"
  [ "${prefixes}" -lt 500000 ] && pass "前缀 ${prefixes} < 500k（集合规模可接受）" || fail "前缀 ${prefixes} ≥ 500k，需按省拆分"
fi

# nft 语法校验（--check 只解析不落地）
if need nft; then
  cat > "${WORKDIR}/probe.nft" <<EOF
table inet secops_spike02_$$ {
  set geo4 { type ipv4_addr; flags interval; auto-merge;
    elements = {
$(sed 's/^/      /' "${WORKDIR}/elements.txt" | sed '$!s/$/,/')
    }
  }
}
EOF
  if nft -c -f "${WORKDIR}/probe.nft" 2>"${WORKDIR}/nft.err"; then
    pass "nft -c 语法校验通过（元素可直接灌入集合）"
  else
    fail "nft -c 校验失败: $(cat "${WORKDIR}/nft.err")"
  fi
else
  skip "无 nft，跳过语法校验"
fi

finish
