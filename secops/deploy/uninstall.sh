#!/usr/bin/env bash
# secops 一条命令卸载脚本。
#
# 默认行为（不丢数据）：
#   1. 停并禁用 secops-web、secopsd；
#   2. 删除两个 systemd 单元与二进制、管理台静态页；
#   3. 删除 secops 自己建的 nft 表（否则"卸载了还在拦"）——要保留加 --keep-rules；
#   4. 保留 /etc/secops 与 /var/lib/secops（里面有策略、快照、审计、令牌）。
#
# 彻底删除：sudo bash uninstall.sh --purge
#   → 再删配置、数据、/run/secops，并删除 secops 系统用户。
#
# 用法：
#   sudo bash uninstall.sh
#   sudo bash uninstall.sh --keep-rules      # 保留内核里的 inet secops 表
#   sudo bash uninstall.sh --purge --yes     # 配置数据一起删（--yes 免交互）
#   bash uninstall.sh --prefix /tmp/scinst   # 卸载演练目录
set -euo pipefail

PROG=$(basename "$0")

PREFIX=""
BIN_DIR="/usr/local/bin"
CONF_DIR="/etc/secops"
DATA_DIR="/var/lib/secops"
WEB_DIR="/usr/share/secops/web"
UNIT_DIR="/etc/systemd/system"
SERVICE_USER="secops"

KEEP_RULES=0
PURGE=0
YES=0

say()  { printf '%s\n' "$*"; }
info() { printf '[secops] %s\n' "$*"; }
warn() { printf '[secops][警告] %s\n' "$*" >&2; }
die()  { printf '[secops][失败] %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
	case "$1" in
		--prefix) PREFIX=${2:?}; shift 2 ;;
		--bin-dir) BIN_DIR=${2:?}; shift 2 ;;
		--config-dir) CONF_DIR=${2:?}; shift 2 ;;
		--data-dir) DATA_DIR=${2:?}; shift 2 ;;
		--web-dir) WEB_DIR=${2:?}; shift 2 ;;
		--keep-rules) KEEP_RULES=1; shift ;;
		--purge) PURGE=1; shift ;;
		--yes) YES=1; shift ;;
		-h|--help)
			say "用法: sudo bash $PROG [--prefix DIR] [--keep-rules] [--purge] [--yes]"
			exit 0 ;;
		*) die "未知参数 $1（用 --help 看用法）" ;;
	esac
done

if [ -n "$PREFIX" ]; then
	PREFIX=${PREFIX%/}
	BIN_DIR="$PREFIX/bin"
	CONF_DIR="$PREFIX/etc/secops"
	DATA_DIR="$PREFIX/var/lib/secops"
	WEB_DIR="$PREFIX/share/secops/web"
	UNIT_DIR="$PREFIX/etc/systemd/system"
fi

[ "$(uname -s)" = "Linux" ] || die "只支持 Linux"
IS_ROOT=0
[ "$(id -u)" -eq 0 ] && IS_ROOT=1
if [ "$IS_ROOT" -eq 0 ] && [ -z "$PREFIX" ]; then
	die "需要 root（请用 sudo），或加 --prefix 卸载演练目录"
fi

SUDO=""
[ "$IS_ROOT" -eq 0 ] && SUDO=""

# ---------- 目标表名 ----------
TABLE="secops"
if [ -f "$CONF_DIR/config.json" ]; then
	t=$(sed -n 's/.*"table"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9_.-]*\)".*/\1/p' "$CONF_DIR/config.json" 2>/dev/null | head -1)
	[ -n "${t:-}" ] && TABLE="$t"
fi

# ---------- 1. 停服务 ----------
if command -v systemctl >/dev/null 2>&1; then
	for u in secops-web secopsd; do
		if systemctl list-unit-files "$u.service" >/dev/null 2>&1; then
			systemctl stop "$u" >/dev/null 2>&1 || true
			systemctl disable "$u" >/dev/null 2>&1 || true
			systemctl reset-failed "$u" >/dev/null 2>&1 || true
			info "已停止并禁用 $u"
		fi
	done
else
	warn "没有 systemctl（容器？）：跳过服务停止"
fi

# ---------- 2. 删单元与文件 ----------
for u in secopsd.service secops-web.service; do
	if [ -f "$UNIT_DIR/$u" ]; then
		rm -f "$UNIT_DIR/$u"
		info "已删除 $UNIT_DIR/$u"
	fi
done
command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload >/dev/null 2>&1 || true

[ -f "$BIN_DIR/secops" ] && { rm -f "$BIN_DIR/secops"; info "已删除 $BIN_DIR/secops"; }

if [ -d "$WEB_DIR" ]; then
	rm -f "$WEB_DIR/index.html"
	rmdir "$WEB_DIR" 2>/dev/null || true
	rmdir "$(dirname "$WEB_DIR")" 2>/dev/null || true
	info "已删除管理台静态页 $WEB_DIR"
fi

[ -f "$CONF_DIR/web.token" ] && [ "$PURGE" -eq 0 ] && info "保留 Web 令牌：$CONF_DIR/web.token"

# ---------- 3. 删自己的 nft 表 ----------
RULES_RESULT="已删除 inet $TABLE"
if [ "$KEEP_RULES" -eq 1 ]; then
	RULES_RESULT="按要求保留 inet $TABLE（生效到 reboot；手工删：nft delete table inet $TABLE）"
	warn "$RULES_RESULT"
else
	if command -v nft >/dev/null 2>&1; then
		if nft list table inet "$TABLE" >/dev/null 2>&1; then
			if nft delete table inet "$TABLE" >/dev/null 2>&1; then
				info "已删除内核表 inet $TABLE（避免「卸载了还在拦」）"
			else
				warn "删除 inet $TABLE 失败（权限不足？）：请手工执行 nft delete table inet $TABLE"
			fi
		else
			RULES_RESULT="内核里没有 inet $TABLE，无需删除"
			info "$RULES_RESULT"
		fi
	else
		RULES_RESULT="本机没有 nft，未做表清理"
		info "$RULES_RESULT"
	fi
fi

# ---------- 4. 彻底删除 ----------
if [ "$PURGE" -eq 1 ]; then
	if [ "$YES" -eq 0 ] && [ -t 0 ]; then
		read -r -p "将永久删除 $CONF_DIR 与 $DATA_DIR（含审计、快照、策略、令牌）。输入 yes 确认: " ans
		[ "$ans" = "yes" ] || die "已取消"
	fi
	for d in "$CONF_DIR" "$DATA_DIR" "$PREFIX/run/secops" "/run/secops"; do
		[ -n "$d" ] || continue
		if [ -e "$d" ]; then rm -rf "$d"; info "已删除 $d"; fi
	done
	if [ -n "$PREFIX" ]; then
		find "$PREFIX" -depth -type d -empty -delete 2>/dev/null || true
	fi
	if [ "$IS_ROOT" -eq 1 ] && [ -z "$PREFIX" ] && id "$SERVICE_USER" >/dev/null 2>&1; then
		userdel "$SERVICE_USER" >/dev/null 2>&1 || warn "删除用户 $SERVICE_USER 失败（可能有进程在用）"
		info "已删除系统用户 $SERVICE_USER"
	fi
else
	[ -d "$CONF_DIR" ] && info "保留配置：$CONF_DIR（彻底删：--purge）"
	[ -d "$DATA_DIR" ] && info "保留数据：$DATA_DIR（审计/快照/策略，--purge 才删）"
fi

say ""
say "========== 卸载完成 =========="
[ "$PURGE" -eq 1 ] && say "配置与数据：已删除" || say "配置与数据：已保留（重新安装会接着用）"
say "内核防火墙：$RULES_RESULT"
say "如有自定义的 nginx 反代配置，请自行删除（本脚本不碰 /etc/nginx）。"
