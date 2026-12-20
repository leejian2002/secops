#!/usr/bin/env bash
# secops 一条命令安装脚本。
#
# 目标：把"装二进制 / 建目录 / 建账号 / 装 web / 装 systemd / 生成令牌 / 启动 /
# nginx 日志接入 / 自检"压成一条命令，且**可重复执行**（升级 = 再跑一次）。
#
# 用法：
#   sudo bash install.sh                     # 默认系统路径安装并启动
#   sudo bash install.sh --url https://...   # 二进制不在本地时从 URL 拉
#   sudo bash install.sh --no-start          # 只装不启动（先看文件再上）
#   bash install.sh --prefix /tmp/scinst --no-systemd   # 演练/容器（非 root 也可）
#
# 纪律：
#   - 已存在的 /etc/secops/config.json 与 policy/fw.json **绝不覆盖**（--force-config 才覆盖）；
#   - 不写 nftables.service，不碰系统默认表，只装 secops 自己的表（等 fw apply 时才有）；
#   - 每一步失败立即退出，不留下"装了一半"的状态而不告诉你。
set -euo pipefail

PROG=$(basename "$0")
VERSION="1.0.0"

# ---------- 默认路径 ----------
PREFIX=""
BIN_DIR="/usr/local/bin"
CONF_DIR="/etc/secops"
DATA_DIR="/var/lib/secops"
WEB_DIR="/usr/share/secops/web"
UNIT_DIR="/etc/systemd/system"
SERVICE_USER="secops"

WITH_SYSTEMD=1
START=1
FORCE_CONFIG=0
BIN_URL=""
WEB_PORT=""

say()  { printf '%s\n' "$*"; }
info() { printf '[secops] %s\n' "$*"; }
warn() { printf '[secops][警告] %s\n' "$*" >&2; }
die()  { printf '[secops][失败] %s\n' "$*" >&2; exit 1; }

usage() {
	cat <<EOF
$PROG $VERSION — secops 安装脚本

用法: sudo bash $PROG [选项]

  --prefix DIR      演练/容器模式：所有路径挂到 DIR 下（bin/ etc/ var/ share/），自动 --no-systemd
  --bin-dir DIR     二进制目录（默认 /usr/local/bin）
  --config-dir DIR  配置目录（默认 /etc/secops）
  --data-dir DIR    数据目录（默认 /var/lib/secops）
  --web-dir DIR     静态页目录（默认 /usr/share/secops/web）
  --url URL         从 URL 下载二进制（默认用脚本同目录的 secops-linux-\$arch / secops）
  --web-port PORT   覆盖 web.listen 端口（默认保持配置里的 8443；仍只监听回环）
  --no-start        安装后不启动服务
  --no-systemd      不安装/不启动 systemd 单元（容器、无 systemd 环境用）
  --force-config    覆盖已存在的 config.json（默认绝不覆盖）
  --no-build        make install 传进来的兼容开关（脚本本身不编译）
  -h, --help        本帮助

安装后自检：systemctl is-active secopsd；secops env；web 令牌在 <config-dir>/web.token
卸载：sudo bash uninstall.sh [--purge]
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
		--prefix) PREFIX=${2:?}; shift 2 ;;
		--bin-dir) BIN_DIR=${2:?}; shift 2 ;;
		--config-dir) CONF_DIR=${2:?}; shift 2 ;;
		--data-dir) DATA_DIR=${2:?}; shift 2 ;;
		--web-dir) WEB_DIR=${2:?}; shift 2 ;;
		--url) BIN_URL=${2:?}; shift 2 ;;
		--web-port) WEB_PORT=${2:?}; shift 2 ;;
		--no-start) START=0; shift ;;
		--no-systemd) WITH_SYSTEMD=0; shift ;;
		--force-config) FORCE_CONFIG=1; shift ;;
		--no-build) shift ;;  # make install 传进来，脚本不编译，兼容占位
		-h|--help) usage; exit 0 ;;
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
	WITH_SYSTEMD=0
fi

SRC=$(dirname "$(readlink -f "$0")")
# 脚本可能在 deploy/ 下（发布包布局），也可能被拷到包根目录
BASE=$(dirname "$SRC")
[ -f "$SRC/etc/config.json" ] && BASE="$SRC"
IS_ROOT=0
[ "$(id -u)" -eq 0 ] && IS_ROOT=1
if [ "$IS_ROOT" -eq 0 ] && [ -z "$PREFIX" ]; then
	die "需要 root（请用 sudo），或加 --prefix 装到自己的目录做演练"
fi

# ---------- 平台检查 ----------
[ "$(uname -s)" = "Linux" ] || die "只支持 Linux（当前 $(uname -s)）"
case "$(uname -m)" in
	x86_64|amd64) ARCH=amd64 ;;
	aarch64|arm64) ARCH=arm64 ;;
	*) die "不支持的架构 $(uname -m)（只提供 amd64/arm64）" ;;
esac
info "架构 linux/$ARCH，安装目录 bin=$BIN_DIR conf=$CONF_DIR data=$DATA_DIR web=$WEB_DIR"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# ---------- 1. 取二进制 ----------
# 只查存在性，不查可执行位：发布包（尤其 Windows 打包）可能丢掉 x 位，
# 找到后统一 chmod +x，避免"文件在却找不到"。
pick_bin() {
	for c in "$BASE/bin/secops-linux-$ARCH" "$BASE/secops-linux-$ARCH" "$BASE/bin/secops" "$BASE/secops"; do
		if [ -f "$c" ]; then echo "$c"; return 0; fi
	done
	return 1
}

if [ -n "$BIN_URL" ]; then
	info "下载二进制：$BIN_URL"
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --retry 3 -o "$TMP/secops" "$BIN_URL" || die "下载失败：$BIN_URL"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$TMP/secops" "$BIN_URL" || die "下载失败：$BIN_URL"
	else
		die "既没有 curl 也没有 wget，无法下载；请把二进制放到脚本同目录再跑"
	fi
	SRC_BIN="$TMP/secops"
else
	SRC_BIN=$(pick_bin) || die "找不到二进制。把 secops-linux-$ARCH 放到脚本同目录，或用 --url 指定下载地址"
fi
chmod +x "$SRC_BIN"
"$SRC_BIN" version >/dev/null 2>&1 || die "二进制无法执行（架构不符或下载损坏）：$SRC_BIN"

# ---------- 2. 目录 ----------
if [ "$IS_ROOT" -eq 1 ]; then
	install -d -m 0755 "$BIN_DIR"
	install -d -m 0750 "$CONF_DIR" "$DATA_DIR" "$DATA_DIR/policy" "$DATA_DIR/snapshots" "$DATA_DIR/log"
	install -d -m 0755 "$WEB_DIR"
else
	mkdir -p "$BIN_DIR" "$CONF_DIR" "$DATA_DIR/policy" "$DATA_DIR/snapshots" "$DATA_DIR/log" "$WEB_DIR"
fi
install -m 0755 "$SRC_BIN" "$BIN_DIR/secops"
info "已安装二进制：$BIN_DIR/secops（$("$BIN_DIR/secops" version)）"

# ---------- 3. web 静态页 ----------
if [ -f "$BASE/web/index.html" ]; then
	install -m 0644 "$BASE/web/index.html" "$WEB_DIR/index.html"
else
	warn "找不到 web/index.html（管理台页面缺失，Web 会 404；其余功能不受影响）"
fi

# ---------- 4. 配置与策略（默认不覆盖） ----------
rewrite_paths() {
	# 前缀模式下把配置里的出厂绝对路径改到前缀下，否则令牌/隔离区会写到系统目录
	[ -f "$1" ] || return 0
	sed -i "s#/etc/secops/#$CONF_DIR/#g; s#/var/lib/secops/#$DATA_DIR/#g; s#/usr/share/secops/web#$WEB_DIR#g; s#/run/secops#$RUN_DIR#g" "$1"
	# 还要处理"路径正好等于出厂根"的写法（root 字段通常不带结尾斜杠）
	sed -i "s#\"/var/lib/secops\"#\"$DATA_DIR\"#g; s#\"/etc/secops\"#\"$CONF_DIR\"#g" "$1"
}

RUN_DIR="/run/secops"
[ -n "$PREFIX" ] && RUN_DIR="$PREFIX/run/secops"

CFG="$CONF_DIR/config.json"
CFG_NEW=0
if [ -f "$CFG" ] && [ "$FORCE_CONFIG" -eq 0 ]; then
	info "保留已有配置：$CFG（要覆盖加 --force-config）"
else
	if [ -f "$BASE/etc/config.json" ]; then
		install -m 0600 "$BASE/etc/config.json" "$CFG"
		CFG_NEW=1
		info "已写入配置：$CFG"
	else
		die "找不到 etc/config.json 模板（请用完整交付包执行）"
	fi
fi
# 只在"刚从模板写出来"时改路径；已有配置再改会把前缀越套越深
[ "$CFG_NEW" -eq 1 ] && rewrite_paths "$CFG"

POL="$DATA_DIR/policy/fw.json"
if [ -f "$POL" ]; then
	info "保留已有策略：$POL"
else
	if [ -f "$BASE/etc/policy/fw.json" ]; then
		install -m 0600 "$BASE/etc/policy/fw.json" "$POL"
		info "已写入示例策略：$POL（里面是占位 IP，上线前必须改成你的管理入口）"
	fi
fi

if [ -n "$WEB_PORT" ]; then
	sed -i "s#\"listen\": *\"127.0.0.1:[0-9]*\"#\"listen\": \"127.0.0.1:$WEB_PORT\"#" "$CFG"
	info "web.listen 已改为 127.0.0.1:$WEB_PORT（只监听回环）"
fi

# ---------- 5. web 专用账号（systemd 模式） ----------
WEBUID=""
if [ "$WITH_SYSTEMD" -eq 1 ]; then
	if ! id "$SERVICE_USER" >/dev/null 2>&1; then
		useradd -r -s /sbin/nologin -d /var/lib/secops "$SERVICE_USER" 2>/dev/null \
			|| die "创建用户 $SERVICE_USER 失败（无 useradd？）"
		info "已创建系统用户：$SERVICE_USER"
	else
		info "系统用户已存在：$SERVICE_USER"
	fi
	WEBUID=$(id -u "$SERVICE_USER")
else
	WEBUID=$(id -u)
fi

# ---------- 5.1 账号库目录（Web 登录） ----------
# 账号文件默认 <data>/web/users.json（只存密码哈希）。secops-web 以非 root 运行，
# 需要自己的可写目录；同时要能穿过数据根目录。
if [ "$IS_ROOT" -eq 1 ] && [ "$WITH_SYSTEMD" -eq 1 ]; then
	install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0700 "$DATA_DIR/web"
	chgrp "$SERVICE_USER" "$DATA_DIR" 2>/dev/null || true
	chmod 0750 "$DATA_DIR" 2>/dev/null || true
	info "账号库目录：$DATA_DIR/web（$SERVICE_USER 可写，0700）"
else
	mkdir -p "$DATA_DIR/web"
	chmod 0700 "$DATA_DIR/web" 2>/dev/null || true
	info "账号库目录：$DATA_DIR/web（当前用户可写，0700）"
fi

# secops-web 以该 uid 连 unix socket，必须出现在 api.allow_uids 否则被 SO_PEERCRED 拒绝
"$BIN_DIR/secops" config allow-uid --uid "$WEBUID" --config "$CFG" >/dev/null \
	|| die "写入 api.allow_uids 失败（$CFG 不可解析？）"
info "api.allow_uids 已包含 uid $WEBUID（secops-web 的运行账号）"

# ---------- 6. 令牌 ----------
TOKEN_FILE="$CONF_DIR/web.token"
if [ -s "$TOKEN_FILE" ]; then
	info "保留已有 Web 令牌：$TOKEN_FILE"
else
	"$BIN_DIR/secops" token-init --config "$CFG" >/dev/null || die "生成 Web 令牌失败"
	chmod 0600 "$TOKEN_FILE" 2>/dev/null || true
	info "已生成 Web 令牌：$TOKEN_FILE"
fi
if [ "$WITH_SYSTEMD" -eq 1 ] && [ -n "$WEBUID" ] && [ -s "$TOKEN_FILE" ]; then
	# secops-web 以 User=secops 运行，0600 root 令牌它读不了 → 给组读、组=secops
	chown "0:$(id -g "$SERVICE_USER")" "$TOKEN_FILE" 2>/dev/null || true
	chmod 0640 "$TOKEN_FILE" 2>/dev/null || true
fi
if [ "$WITH_SYSTEMD" -eq 1 ] && [ -n "$WEBUID" ]; then
	# secops-web 以 User=secops 运行：目录要能穿进去，config.json 要能读
	chgrp "$SERVICE_USER" "$CONF_DIR" 2>/dev/null || true
	chmod 0750 "$CONF_DIR" 2>/dev/null || true
	if [ -f "$CFG" ]; then
		chown "0:$(id -g "$SERVICE_USER")" "$CFG" 2>/dev/null || true
		chmod 0640 "$CFG" 2>/dev/null || true
	fi
fi

# ---------- 7. systemd ----------
if [ "$WITH_SYSTEMD" -eq 1 ]; then
	command -v systemctl >/dev/null 2>&1 || die "没有 systemctl；容器环境请加 --no-systemd"
	for u in secopsd.service secops-web.service; do
		[ -f "$SRC/systemd/$u" ] || die "缺少 $SRC/systemd/$u（请用完整交付包）"
		install -m 0644 "$SRC/systemd/$u" "$UNIT_DIR/$u"
	done
	if [ -d /etc/fail2ban ] && [ -d "$SRC/fail2ban/filter.d" ]; then
		install -d -m 0755 /etc/fail2ban/filter.d /etc/fail2ban/jail.d
		install -m 0644 "$SRC"/fail2ban/filter.d/*.conf /etc/fail2ban/filter.d/
		install -m 0644 "$SRC"/fail2ban/jail.d/*.local /etc/fail2ban/jail.d/ 2>/dev/null || true
		info "已铺 fail2ban 模板（filter.d + jail.d）"
	fi
	systemctl daemon-reload
	systemctl enable secopsd secops-web >/dev/null 2>&1 || warn "enable 失败（不影响本次启动）"
	if [ "$START" -eq 1 ]; then
		systemctl restart secopsd
		sleep 1
		if ! systemctl is-active --quiet secopsd; then
			warn "secopsd 未起来，最近日志："
			journalctl -u secopsd -n 15 --no-pager >&2 || true
			die "secopsd 启动失败（看上面的日志；常见原因：nft 不存在、/etc/secops 权限不对）"
		fi
		chmod 0755 /run/secops 2>/dev/null || true
		info "secopsd 已启动"
		if ! systemctl start secops-web; then
			warn "secops-web 启动失败，日志："
			journalctl -u secops-web -n 15 --no-pager >&2 || true
		fi
	fi
else
	info "跳过 systemd（--no-systemd）"
fi

# ---------- 7.1 nginx 访问日志（scanwatch / fail2ban 的数据源） ----------
# access.secops.log 只能由 nginx 的 log_format + access_log 产出；这一步把它接上，
# 避免"开关开了却没有数据"。只加日志：不改现有 access_log、不加限流；
# 同时把蜜罐 location（/secops-trap、/.secops-canary）注入到每个 server { }（location 属
# server 上下文；只影响这两条路径，不改站点日志策略），并预建 /var/log/nginx/secops-trap.log
# （fail2ban 的 logpath 不存在会起不来）、铺 /etc/logrotate.d/secops-nginx
# （轮转后 kill -USR1 让 nginx 重开文件）。
# 没有 nginx 自动跳过（不装 nginx）；改前备份，nginx -t 通过才 reload，失败自动回滚。
if [ -n "$PREFIX" ]; then
	info "演练模式：跳过 nginx 日志接入（未改系统 nginx）"
elif [ -x "$BIN_DIR/secops" ]; then
	if ! "$BIN_DIR/secops" nginx-log; then
		warn "nginx 日志接入未完成（secops 本体已装好）：可修好后重跑 sudo $BIN_DIR/secops nginx-log"
	fi
fi

# ---------- 7.2 蜜罐 jail（默认开启） ----------
# nginx-secops-trap 默认 enabled=true：蜜罐路径正常用户与善意爬虫都不该访问。
# 代价是"访问一次即封 30 天"，停用：sudo secops f2b jail nginx-secops-trap --disable
# 前提是 7.1 已经把日志建出来：logpath 不存在时 fail2ban 启动会失败，所以命令里也做了存在性校验。
if [ -n "$PREFIX" ]; then
	info "演练模式：跳过 fail2ban 蜜罐 jail"
elif [ -d /etc/fail2ban ] && [ -x "$BIN_DIR/secops" ]; then
	if ! "$BIN_DIR/secops" f2b jail nginx-secops-trap --enable; then
		warn "蜜罐 jail 未启用（其余功能不受影响）：可重跑 sudo $BIN_DIR/secops f2b jail nginx-secops-trap --enable"
	fi
fi

# ---------- 8. 自检 ----------
say ""
say "========== 安装完成 =========="
say "二进制     : $BIN_DIR/secops"
say "配置       : $CFG"
say "策略文件   : $POL（守护进程就读这一份；/etc/secops/policy 不参与运行）"
say "数据目录   : $DATA_DIR"
say "Web 页面   : $WEB_DIR/index.html"
say "Web 登录   : http://127.0.0.1:8443/setup （首次打开设置第一个账号）"
if [ -z "$PREFIX" ]; then
	say "扫描日志   : /var/log/nginx/access.secops.log（有 nginx 时由本脚本自动接入 log_format + access_log）"
	say "蜜罐日志   : /var/log/nginx/secops-trap.log（访问 /secops-trap/ 或 /.secops-canary 即写入）"
	say "蜜罐 jail  : nginx-secops-trap 默认开启，命中 1 次封 30 天；停用 sudo $BIN_DIR/secops f2b jail nginx-secops-trap --disable"
fi
if [ "$WITH_SYSTEMD" -eq 1 ]; then
	say "Web 令牌   : $TOKEN_FILE（0640 root:secops；Bearer 默认关闭，需在 config.json 设 web.bearer_enabled=true）"
else
	say "Web 令牌   : $TOKEN_FILE（0600；Bearer 默认关闭，需在 config.json 设 web.bearer_enabled=true）"
fi
if [ "$WITH_SYSTEMD" -eq 1 ] && [ "$START" -eq 1 ]; then
	say "服务状态   : secopsd=$(systemctl is-active secopsd 2>/dev/null || echo unknown) / secops-web=$(systemctl is-active secops-web 2>/dev/null || echo unknown)"
	say ""
	say "接下来四步："
	say "  0) 登录：  ssh -L 8443:127.0.0.1:8443 <你>@<本机> 后浏览器打开 http://127.0.0.1:8443/setup 设置第一个账号"
	say "  1) 改策略：sudo vi $POL   # 把 allow 换成你的运维 IP（占位值 203.0.113.7 是文档示例）"
	say "  2) 预览：  sudo $BIN_DIR/secops fw plan | tail -5   # 必须看到 nft_check: ok 且 blocking: false"
	say "  3) 上线：  sudo $BIN_DIR/secops fw apply          # 60 秒内不确认会自动回滚"
else
	say ""
	say "演练模式：未起服务。可手工验证："
	say "  $BIN_DIR/secops env --config $CFG"
	say "  $BIN_DIR/secops fw plan --config $CFG"
fi
say ""
say "注意：安装只装文件与服务，不改任何防火墙规则；第一次 fw apply 才会建 inet 表。"
say "卸载：sudo bash $SRC/uninstall.sh（默认保留配置与数据；--purge 全删）"
