#!/usr/bin/env bash
# 重启 secops 服务：升级二进制或前端后执行，让新代码生效。
# 用法：sudo ./deploy/restart.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "需要 root 权限，请用 sudo 执行：sudo $0" >&2
  exit 1
fi

UNITS=(secopsd secops-web)

for u in "${UNITS[@]}"; do
  if ! systemctl list-unit-files "$u.service" >/dev/null 2>&1; then
    echo "[skip] $u.service 未安装，跳过"
    continue
  fi
  echo "[restart] $u.service"
  systemctl restart "$u"
  if systemctl is-active --quiet "$u"; then
    echo "  -> active"
  else
    echo "  -> 失败，查看日志：journalctl -u $u -n 20 --no-pager" >&2
    exit 1
  fi
done

echo "完成。secopsd=$(systemctl is-active secopsd 2>/dev/null || echo unknown) / secops-web=$(systemctl is-active secops-web 2>/dev/null || echo unknown)"
