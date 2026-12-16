// Package f2b 封装 fail2ban：模板渲染、状态读取、规则干跑校验。
//
// 版本现实（见方案 §2.4）：Ubuntu 22.04≈0.11.x、Debian 12=1.0.2、上游 1.1.x。
// 本包只依赖 fail2ban-client 的文本输出，不依赖 Python 内部 API，因此跨版本可用；
// 但输出格式有差异，解析做了容错。
package f2b

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/template"
	"time"
)

// Params 是一个 jail 的参数。
type Params struct {
	Name     string `json:"name"`
	Filter   string `json:"filter"`
	LogPath  string `json:"logpath"`
	MaxRetry int    `json:"maxretry"`
	FindTime int    `json:"findtime"` // 秒
	BanTime  int    `json:"bantime"`  // 秒
	Port     string `json:"port"`
	Action   string `json:"action"`
	// IgnoreIP 是永不封禁的地址（空格/逗号分隔的 IP 或 CIDR）。
	// 留空时按 DefaultIgnoreIP 渲染（本机回环 + 私网），避免把内网探针/网关封掉。
	IgnoreIP string `json:"ignoreip,omitempty"`
	// Backend 是日志读取方式；留空沿用 fail2ban 全局默认。
	// Debian/Ubuntu 的 defaults-debian.conf 会把默认设成 systemd，此时 logpath
	// 完全不生效（只读 journal）。按文件日志生成的 jail 必须显式 backend=polling。
	Backend string `json:"backend,omitempty"`
	// Mode 是上游 filter 的模式选择（如 sshd 的 ddos、postfix 的 auth）。
	// fail2ban 0.10 起已把 sshd-ddos / postfix-sasl 这类"单独 filter 文件"
	// 合并进 sshd.conf / postfix.conf，靠 mode 选规则集；继续引用旧文件名会
	// 得到 "No failure-id group"（fail2ban-regex 把不存在的 filter 名当正则字面量）。
	Mode    string `json:"mode,omitempty"`
	Enabled bool   `json:"enabled"`
	// Desc 是给管理台看的一句用途说明：具体到"看哪份日志、命中什么行为"，
	// 不写"安全防护"这类空话。不参与渲染，只随模板列表回显。
	Desc string `json:"desc,omitempty"`
}

// DefaultIgnoreIP 是 ignoreip 的兜底值：回环 + RFC1918 + IPv6 ULA/链路本地。
//
// fail2ban 默认的 ignoreip 只有 127.0.0.1/8，一旦前面有反代/CDN 或内网探针，
// 真封起来第一个被封的往往是自己的监控。宁可默认放行，也要让用户显式删。
const DefaultIgnoreIP = "127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 fe80::/10"

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)

// ValidName 判断 jail/filter 名是否合法（供管理台新增模板时复用同一口径）。
func ValidName(s string) bool { return nameRe.MatchString(s) }

// backendRe 限定 backend 取值（fail2ban 支持 auto/polling/systemd/pyinotify/gamin）。
var backendRe = regexp.MustCompile(`^(auto|polling|systemd|pyinotify|gamin)$`)

// modeRe 限定 filter mode 取值：它是上游 filter 的开关（sshd=ddos、postfix=auth），
// 直接进 jail 配置的值位置，不允许空白/换行。
var modeRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,15}$`)

// ValidateLogPath 校验日志路径：必须是规范化的绝对路径。
//
// 允许不在 /var/log 下（业务日志常在 /opt、/srv 下），但路径会直接进 jail 配置、
// 也会被 root 权限的守护进程读取，因此必须挡住相对路径、换行与控制字符。
func ValidateLogPath(p string) error {
	if p == "" {
		return fmt.Errorf("logpath 不能为空")
	}
	if len(p) > 512 {
		return fmt.Errorf("logpath 过长（>512 字节）")
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return fmt.Errorf("logpath 含换行/控制字符")
	}
	// 目标机是 Linux，用 path（斜杠语义）判断；单测在 Windows 上跑时允许盘符绝对路径，
	// 否则 t.TempDir() 写出的 C:\... 会被误判成相对路径（fail2ban 本身不在 Windows 上跑）。
	if !path.IsAbs(p) && !filepath.IsAbs(p) {
		return fmt.Errorf("logpath 必须是绝对路径: %q", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("logpath 必须是规范化的绝对路径（不允许 .. 或重复斜杠）: %q", p)
	}
	return nil
}

// RequiresIgnoreIP 标记"按 UA 封禁、误封代价高"的规则：必须由使用者显式确认放行清单。
func RequiresIgnoreIP(name string) bool {
	return name == "nginx-secops-badbot"
}

// validateIgnoreIP 校验每个 token 是 IP 或 CIDR：该字段直接进 jail 配置，
// 放任字符串会变成配置注入。
func validateIgnoreIP(s string) error {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == '\n' || r == '\r'
	})
	for _, f := range fields {
		if net.ParseIP(f) != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(f); err == nil {
			continue
		}
		return fmt.Errorf("ignoreip 中的 %q 既不是 IP 也不是 CIDR", f)
	}
	return nil
}

// Validate 做参数硬校验（数值太离谱会直接导致"封所有人"或"永不封"）。
func (p Params) Validate() error {
	if !nameRe.MatchString(p.Name) {
		return fmt.Errorf("jail 名非法（只允许小写字母数字 _ . -）: %q", p.Name)
	}
	if p.Filter == "" {
		return fmt.Errorf("filter 不能为空")
	}
	if err := ValidateLogPath(p.LogPath); err != nil {
		return err
	}
	if p.MaxRetry < 1 || p.MaxRetry > 100 {
		return fmt.Errorf("maxretry 必须在 1..100: %d（=1 仅用于蜜罐类专用日志）", p.MaxRetry)
	}
	if p.FindTime < 10 || p.FindTime > 86400 {
		return fmt.Errorf("findtime 必须在 10..86400 秒: %d", p.FindTime)
	}
	if p.BanTime < 60 || p.BanTime > 31536000 {
		return fmt.Errorf("bantime 必须在 60..31536000 秒: %d", p.BanTime)
	}
	if p.IgnoreIP != "" {
		if err := validateIgnoreIP(p.IgnoreIP); err != nil {
			return err
		}
	}
	// backend 直接进 jail 配置的值位置，只允许 fail2ban 认识的几种取值。
	if p.Backend != "" && !backendRe.MatchString(p.Backend) {
		return fmt.Errorf("backend 非法（只允许 auto/polling/systemd/pyinotify/gamin）: %q", p.Backend)
	}
	if p.Mode != "" && !modeRe.MatchString(p.Mode) {
		return fmt.Errorf("mode 非法（只允许小写字母数字 _ -，如 ddos/auth）: %q", p.Mode)
	}
	if p.Enabled && RequiresIgnoreIP(p.Name) && strings.TrimSpace(p.IgnoreIP) == "" {
		return fmt.Errorf("%s 按 UA 封禁、误封监控探针代价高：启用前必须显式设置 ignoreip（建议 %s）", p.Name, DefaultIgnoreIP)
	}
	return nil
}

const jailTmpl = `# 由 secops 生成，请勿手工编辑（手工改动会被下次 apply 覆盖）
# 生成时间：{{ .Now }}
[{{ .P.Name }}]
enabled  = {{ if .P.Enabled }}true{{ else }}false{{ end }}
filter   = {{ .P.Filter }}
logpath  = {{ .P.LogPath }}
maxretry = {{ .P.MaxRetry }}
findtime = {{ .P.FindTime }}
bantime  = {{ .P.BanTime }}
{{- if .P.Backend }}
backend  = {{ .P.Backend }}
{{- end }}
{{- if .P.Mode }}
mode     = {{ .P.Mode }}
{{- end }}
{{- if .P.IgnoreIP }}
ignoreip = {{ .P.IgnoreIP }}
{{- end }}
{{- if .P.Port }}
port     = {{ .P.Port }}
{{- end }}
{{- if .P.Action }}
banaction = {{ .P.Action }}
{{- end }}
`

type tmplData struct {
	P   Params
	Now string
}

// Render 渲染 jail.d/<name>.local 的内容。
func Render(p Params, now string) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	t, err := template.New("jail").Parse(jailTmpl)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	data := tmplData{P: p, Now: now}
	// 空 ignoreip 一律落默认值：不写这一行等于沿用 fail2ban 的 127.0.0.1/8，
	// 内网探针/网关会被一起封掉。
	if strings.TrimSpace(data.P.IgnoreIP) == "" {
		data.P.IgnoreIP = DefaultIgnoreIP
	}
	// 文件日志必须显式 polling：Debian/Ubuntu 的全局 backend 是 systemd/auto，
	// 此时 logpath 会被完全忽略——现象是"启用成功、jail 在跑、但一条都不命中"
	// （真机 dev-122 上 `fail2ban-client get <jail> logpath` 显示 No file is currently monitored）。
	if strings.TrimSpace(data.P.Backend) == "" {
		data.P.Backend = "polling"
	}
	if err := t.Execute(&b, data); err != nil {
		return "", err
	}
	return b.String(), nil
}

// Templates 是内置模板库。
//
// 复用 fail2ban 上游 filter 的模板（sshd / nginx-* / postfix / mysqld-auth）里，
// sshd-ddos 与 postfix-sasl 用上游 0.10+ 的 filter + mode 组合（sshd.conf 的 ddos 模式、
// postfix.conf 的 auth 模式）——独立的 sshd-ddos.conf / postfix-sasl.conf 已被上游下线，
// Debian/Ubuntu 1.0.2 上并不存在，继续引用只会得到 "No failure-id group"。
// 3 个 nginx-secops-* 是自建 filter（上游没有对应规则），filter 定义见 Filters()，
// 必须随 jail 一起落到 /etc/fail2ban/filter.d，否则 fail2ban 会因为找不到 filter 而启动失败。
func Templates() map[string]Params {
	m := map[string]Params{
		"sshd": {Name: "sshd", Filter: "sshd", LogPath: "/var/log/auth.log",
			MaxRetry: 5, FindTime: 600, BanTime: 3600, Port: "ssh", Enabled: true,
			Desc: "auth.log 里同一 IP 10 分钟内 5 次 sshd 认证失败（Failed password / Invalid user）→ 只封 22 端口 1 小时"},
		"sshd-ddos": {Name: "sshd-ddos", Filter: "sshd", LogPath: "/var/log/auth.log",
			MaxRetry: 20, FindTime: 300, BanTime: 7200, Port: "ssh", Enabled: false,
			Mode: "ddos",
			Desc: "auth.log 里 5 分钟内失败 ≥20 次的 SSH 密集爆破（含同一 IP 轮换用户名）→ 封 2 小时；用上游 sshd.conf 的 ddos 模式（不再依赖已下线的 filter.d/sshd-ddos.conf）"},
		"nginx-http-auth": {Name: "nginx-http-auth", Filter: "nginx-http-auth",
			LogPath: "/var/log/nginx/error.log", MaxRetry: 5, FindTime: 600, BanTime: 3600, Port: "http,https", Enabled: false,
			Desc: "error.log 里 nginx basic auth 连续 401（user not found / password mismatch）→ 10 分钟 5 次封 1 小时，80/443"},
		"nginx-botsearch": {Name: "nginx-botsearch", Filter: "nginx-botsearch",
			LogPath: "/var/log/nginx/access.log", MaxRetry: 10, FindTime: 600, BanTime: 7200, Port: "http,https", Enabled: false,
			Desc: "access.log 里扫描器探测敏感路径（/.git、/.env、/wp-login.php、/phpmyadmin 等返回 404）→ 10 分钟 10 次封 2 小时"},
		"nginx-limit-req": {Name: "nginx-limit-req", Filter: "nginx-limit-req",
			LogPath: "/var/log/nginx/error.log", MaxRetry: 10, FindTime: 300, BanTime: 3600, Port: "http,https", Enabled: false,
			Desc: "error.log 里触发 limit_req 限流（\"limiting requests, excess: ...\"）→ 5 分钟 10 次封 1 小时；需 nginx 先配 limit_req_zone"},
		"wordpress-auth": {Name: "wordpress-auth", Filter: "wordpress-auth",
			LogPath: "/var/log/nginx/access.log", MaxRetry: 5, FindTime: 600, BanTime: 3600, Port: "http,https", Enabled: false,
			Desc: "access.log 里对 POST /wp-login.php 的登录爆破（返回 200/302）→ 10 分钟 5 次封 1 小时"},
		"postfix-sasl": {Name: "postfix-sasl", Filter: "postfix", LogPath: "/var/log/mail.log",
			MaxRetry: 5, FindTime: 600, BanTime: 7200, Port: "smtp,ssmtp", Enabled: false,
			Mode: "auth",
			Desc: "mail.log 里 Postfix SASL 认证失败（\"SASL LOGIN authentication failed\"）→ 10 分钟 5 次封 2 小时，25/465；用上游 postfix.conf 的 auth 模式（不再依赖 filter.d/postfix-sasl.conf）"},
		"mysql-auth": {Name: "mysql-auth", Filter: "mysqld-auth",
			LogPath: "/var/log/mysql/error.log", MaxRetry: 5, FindTime: 600, BanTime: 3600, Port: "3306", Enabled: false,
			Desc: "MySQL error.log 里登录失败（\"Access denied for user\"）→ 10 分钟 5 次封 1 小时，只封 3306"},

		// --- 自建：漏扫路径指纹（长封，置信度高）---
		"nginx-secops-scan": {Name: "nginx-secops-scan", Filter: "nginx-secops-scan",
			LogPath: "/var/log/nginx/access.secops.log", MaxRetry: 6, FindTime: 300, BanTime: 86400,
			Port: "http,https", Action: "nftables-multiport", Enabled: false,
			Desc: "自建：access.secops.log 里漏扫指纹（/.env、/.git/HEAD、/actuator、/swagger-ui、.sql/.bak/.zip 等敏感文件）返回 4xx/5xx → 5 分钟 6 次封 24 小时"},
		// --- 自建：蜜罐禁区（maxretry=1，零误报，超长封）---
		// 默认开启：蜜罐路径正常用户与善意爬虫都不该访问，装上就该守住。
		// 代价是"访问一次即封 30 天"（含误点与爬虫），停用方式见 README
		// （sudo secops f2b jail nginx-secops-trap --disable）。
		"nginx-secops-trap": {Name: "nginx-secops-trap", Filter: "nginx-secops-trap",
			LogPath: "/var/log/nginx/secops-trap.log", MaxRetry: 1, FindTime: 86400, BanTime: 2592000,
			Port: "http,https", Action: "nftables-multiport", Enabled: true,
			Desc: "自建：secops-trap.log 里蜜罐禁区被访问（/secops-trap、/.secops-canary；正常用户与善意爬虫都不该碰）→ 命中 1 次即封 30 天"},
		// --- 自建：伪造/低级 UA（短封，只做降噪）---
		"nginx-secops-badbot": {Name: "nginx-secops-badbot", Filter: "nginx-secops-badbot",
			LogPath: "/var/log/nginx/access.secops.log", MaxRetry: 10, FindTime: 600, BanTime: 3600,
			Port: "http,https", Action: "nftables-multiport", Enabled: false,
			Desc: "自建：access.secops.log 里扫描器 UA（sqlmap、nikto、nuclei、zgrab、acunetix 等）拿到 4xx → 10 分钟 10 次封 1 小时（UA 可伪造，只做降噪）"},
	}
	// ignoreip 默认落到"本机 + 私网"，避免启用即误封内网探针；
	// badbot 例外：它按 UA 封禁、误封代价高，必须由使用者显式确认放行清单（见 Validate）。
	for name, p := range m {
		// 所有模板都显式指定 nftables：不写时 fail2ban 会按发行版默认走 iptables，
		// 在一台机器上出现"一部分规则在 nft、一部分在 iptables"的排查地狱。
		if p.Action == "" {
			p.Action = "nftables-multiport"
		}
		if !RequiresIgnoreIP(name) && p.IgnoreIP == "" {
			p.IgnoreIP = DefaultIgnoreIP
		}
		m[name] = p
	}
	return m
}

// Filters 返回自建 filter 的定义（需写入 /etc/fail2ban/filter.d/<name>.conf）。
//
// 共同前提：nginx 必须使用含 "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" 的
// log_format（见 README 的 log_format secops），否则正则会匹配不到。
func Filters() map[string]string {
	return map[string]string{
		"nginx-secops-scan": `# secops：漏扫路径/扩展名指纹
# 只匹配 4xx/5xx：正常业务 URL 即使带 .zip/.sql 参数也不会被误判（真被误判也会因状态码 200 被排除）
# 覆盖两类指纹：敏感路径（/.env、/.git/HEAD、/actuator…）与备份/打包文件（.sql/.bak/.old/.swp/.zip/.tar.gz）
[Definition]
failregex = ^<HOST> - .* "(?:GET|POST|HEAD|PUT) [^"]*(?:/\.env|/\.git/(?:config|HEAD|index|logs/)|/wp-login\.php|/xmlrpc\.php|/phpmyadmin|/phpinfo\.php|/\.ssh/|/actuator(?:/|\?|"|$)|/console|/manager/html|/swagger-ui|/v2/api-docs|/druid|/nacos|/solr/|/_ignition|/telescope|/vendor/phpunit|/cgi-bin/|/\.DS_Store|\.(?:tar\.gz|sql|bak|old|swp|zip))[^"]*" (?:400|403|404|405|500)
ignoreregex = ^<HOST> - .* "(?:GET|POST|HEAD) /(?:health|healthz|ping|liveness|readiness)[^"]*"
datepattern = ^[^\[]*\[({DATE})
`,
		"nginx-secops-trap": `# secops：蜜罐禁区（正常用户与善意爬虫都不应访问，命中即恶意）
# 配套 nginx：location ~ ^/(secops-trap|\.secops-canary) { access_log /var/log/nginx/secops-trap.log secops; return 404; }
# 并在 robots.txt 中 Disallow: /secops-trap/ —— 读了 robots 又访问禁区的，必是恶意爬虫
[Definition]
failregex = ^<HOST> - .* "(?:GET|POST|HEAD|PUT|OPTIONS) /(?:secops-trap|\.secops-canary)[^"]*"
ignoreregex =
datepattern = ^[^\[]*\[({DATE})
`,
		"nginx-secops-badbot": `# secops：扫描器/采集器 UA 指纹（UA 可伪造，仅短封降噪，不要长封）
# 只列正常浏览器绝不会出现的扫描器 UA；python-requests / Go-http-client / curl 这类
# 通用客户端只进 nginx 的 $secops_badbot 观测 map，不进本规则——监控探针常用它们，
# 真封会先打掉自己的探针。
# (?i) 让大小写变体（Nuclei/Xray/WPScan）一并命中。
[Definition]
failregex = (?i)^<HOST> - .*"[^"]*" (?:400|401|403|404|405|444|499|500|502|503) \d+ "[^"]*" "(?:sqlmap|nikto|nuclei|xray|acunetix|awvs|nessus|masscan|zgrab|gobuster|ffuf|dirsearch|wpscan|libwww-perl|zmeu)[^"]*"
ignoreregex = ^<HOST> - .* "[^"]*(?:GET|POST|HEAD|PUT) /(?:health|healthz|ping)[^"]*"
datepattern = ^[^\[]*\[({DATE})
`,
	}
}

// Jail 是单个 jail 的运行状态。
type Jail struct {
	Name      string   `json:"name"`
	Failed    int      `json:"failed"`
	Banned    int      `json:"banned"`
	BannedIPs []string `json:"banned_ips,omitempty"`
}

// Status 是 fail2ban 的整体状态。
type Status struct {
	Running bool   `json:"running"`
	Jails   []Jail `json:"jails"`
	Version string `json:"version,omitempty"`
}

func client(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "fail2ban-client", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("fail2ban-client %s 失败: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Available 判断本机是否装了 fail2ban-client；管理台据此区分"没装"和"装了但没跑"。
func Available() bool {
	_, err := exec.LookPath("fail2ban-client")
	return err == nil
}

// GetStatus 读取整体状态与各 jail 的封禁情况。
func GetStatus() (Status, error) {
	var s Status
	out, err := client("status")
	if err != nil {
		return s, err
	}
	s.Running = true
	jails := parseJailList(out)
	for _, j := range jails {
		out, err := client("status", j)
		if err != nil {
			s.Jails = append(s.Jails, Jail{Name: j})
			continue
		}
		s.Jails = append(s.Jails, parseJailStatus(j, out))
	}
	if v, err := client("--version"); err == nil {
		s.Version = firstNonEmptyLine(v)
	}
	return s, nil
}

func firstNonEmptyLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			return t
		}
	}
	return ""
}

func parseJailList(out string) []string {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "Jail list:") {
			part := strings.SplitN(l, "Jail list:", 2)[1]
			part = strings.TrimSpace(part)
			if part == "" {
				return nil
			}
			var js []string
			for _, f := range strings.Split(part, ",") {
				if t := strings.TrimSpace(f); t != "" {
					js = append(js, t)
				}
			}
			return js
		}
	}
	return nil
}

func parseJailStatus(name, out string) Jail {
	j := Jail{Name: name}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.Contains(l, "Currently banned:"):
			j.Banned = atoi(after(l, "Currently banned:"))
		case strings.Contains(l, "Total failed:"):
			j.Failed = atoi(after(l, "Total failed:"))
		case strings.Contains(l, "Banned IP list:"):
			for _, ip := range strings.Fields(after(l, "Banned IP list:")) {
				j.BannedIPs = append(j.BannedIPs, ip)
			}
		}
	}
	return j
}

func after(l, key string) string {
	i := strings.Index(l, key)
	if i < 0 {
		return ""
	}
	return strings.TrimSpace(l[i+len(key):])
}

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	if n < 0 {
		return 0
	}
	return n
}

// DryRunResult 是规则干跑的结果。
type DryRunResult struct {
	Matched int    `json:"matched"`
	Missed  int    `json:"missed"`
	Raw     string `json:"raw,omitempty"`
}

// DryRun 用 fail2ban-regex 在真实日志上回放规则，统计命中。
//
// 这是 AI 生成规则上线前的强制闸门：命中 0 说明 filter 与日志格式根本不匹配。
func DryRun(logPath, filter string) (DryRunResult, error) {
	cmd := exec.Command("fail2ban-regex", logPath, filter)
	out, err := cmd.CombinedOutput()
	text := string(out)
	res := parseRegexOutput(text)
	if err != nil {
		return res, fmt.Errorf("fail2ban-regex 执行失败: %v: %s", err, strings.TrimSpace(text))
	}
	return res, nil
}

var (
	reMatched = regexp.MustCompile(`(\d+)\s+matched`)
	reLines   = regexp.MustCompile(`Lines:\s+(\d+)\s+lines,\s+(\d+)\s+ignored,\s+(\d+)\s+matched,\s+(\d+)\s+missed`)
)

func parseRegexOutput(text string) DryRunResult {
	var r DryRunResult
	r.Raw = text
	if m := reLines.FindStringSubmatch(text); m != nil {
		r.Matched = atoi(m[3])
		r.Missed = atoi(m[4])
		return r
	}
	if m := reMatched.FindStringSubmatch(text); m != nil {
		r.Matched = atoi(m[1])
	}
	return r
}

// ApplyOptions 描述一次"把模板落到 jail.d/filter.d"的操作。
type ApplyOptions struct {
	FilterDir string
	JailDir   string
	DryRun    bool
	Reload    bool
	Now       string
	// FilterText 是调用方自带的 filter 定义（AI 规则工厂生成）。
	// 非空时写入 filter.d/<Filter>.conf，并与 jail 一起参与失败回滚；
	// 为空时沿用内置 filter 行为（发行版 filter 只提示、不覆盖）。
	FilterText string
}

// ApplyResult 是落盘结果；DryRun 时只有 Rendered 与路径。
type ApplyResult struct {
	Name       string   `json:"name"`
	Enabled    bool     `json:"enabled"`
	FilterPath string   `json:"filter_path"`
	JailPath   string   `json:"jail_path"`
	Rendered   string   `json:"rendered,omitempty"`
	Wrote      bool     `json:"wrote"`
	Tested     bool     `json:"tested"`
	Reloaded   bool     `json:"reloaded"`
	Output     string   `json:"output,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
}

// Apply 渲染并写入一个 jail，随后 `fail2ban-client -t` 校验；校验失败会回滚文件。
//
// 只写 jail.d/<name>.local；自建 filter（nginx-secops-*）同时写 filter.d/<name>.conf。
// 发行版自带的 filter 不写、不覆盖，缺失时只给 warning（写空文件反而会让 jail 起不来）。
func Apply(p Params, o ApplyOptions) (ApplyResult, error) {
	if err := p.Validate(); err != nil {
		return ApplyResult{}, err
	}
	if o.FilterDir == "" || o.JailDir == "" {
		return ApplyResult{}, fmt.Errorf("filter_dir / jail_dir 未配置")
	}
	if o.Now == "" {
		o.Now = time.Now().UTC().Format(time.RFC3339)
	}
	res := ApplyResult{
		Name: p.Name, Enabled: p.Enabled,
		JailPath: filepath.Join(o.JailDir, p.Name+".local"),
	}
	text, err := Render(p, o.Now)
	if err != nil {
		return res, err
	}
	res.Rendered = text

	customFilter, hasCustom := Filters()[p.Filter]
	if o.FilterText != "" {
		customFilter, hasCustom = o.FilterText, true
	}
	res.FilterPath = filepath.Join(o.FilterDir, p.Filter+".conf")
	if !hasCustom {
		if _, err := os.Stat(res.FilterPath); err != nil {
			res.Warnings = append(res.Warnings, "发行版可能没有 filter "+p.Filter+".conf，启用前请确认（缺 filter 时 fail2ban 会启动失败）")
		}
	}
	if o.DryRun {
		return res, nil
	}

	backups := map[string]*fileBackup{}
	save := func(path string, data []byte, mode os.FileMode) error {
		old, err := readBackup(path)
		if err != nil {
			return err
		}
		backups[path] = old
		if err := writeAtomic(path, data, mode); err != nil {
			return err
		}
		return nil
	}
	restoreAll := func() {
		for path, old := range backups {
			if old.exists {
				_ = writeAtomic(path, old.data, old.mode)
			} else {
				_ = os.Remove(path)
			}
		}
	}

	if err := os.MkdirAll(o.JailDir, 0o755); err != nil {
		return res, err
	}
	if hasCustom {
		if err := os.MkdirAll(o.FilterDir, 0o755); err != nil {
			return res, err
		}
		if err := save(res.FilterPath, []byte(customFilter), 0o644); err != nil {
			return res, err
		}
	}
	if err := save(res.JailPath, []byte(text), 0o644); err != nil {
		restoreAll()
		return res, err
	}
	res.Wrote = true

	out, err := client("-t")
	res.Output = strings.TrimSpace(out)
	res.Tested = err == nil
	if err != nil {
		restoreAll()
		res.Wrote = false
		return res, fmt.Errorf("fail2ban 配置校验失败，已恢复原文件: %w", err)
	}
	if !o.Reload {
		return res, nil
	}
	// 只重启这一个 jail：fail2ban 1.0.x 的 `reload` 在 banaction 变化时
	// 会留下"没有 action"的 jail（实测 1.0.2：`get <jail> actions` 为空，
	// 之后 Ban 只记账、nft 里没有地址，属于静默失效）。`restart <jail>`
	// 会真正按新配置重建 action（含把当前封禁恢复到 nft）。
	out, err = client("restart", p.Name)
	if err != nil {
		// 新建的 jail 还没在运行，restart 会报错；退回整体 reload。
		out, err = client("reload")
	}
	if err != nil {
		// 文件本身已通过 -t；reload 失败通常是服务没跑。保留文件，交给运维启动后生效。
		res.Output = strings.TrimSpace(res.Output + "\n" + out)
		res.Warnings = append(res.Warnings, "reload 失败（fail2ban 可能没在运行）：配置已落盘，启动/重载后生效")
		return res, nil
	}
	res.Reloaded = true
	res.Output = strings.TrimSpace(res.Output + "\n" + out)
	return res, nil
}

type fileBackup struct {
	exists bool
	data   []byte
	mode   os.FileMode
}

func readBackup(path string) (*fileBackup, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &fileBackup{}, nil
		}
		return nil, err
	}
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	return &fileBackup{exists: true, data: b, mode: mode}, nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".f2b-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, mode); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// RealIPInfo 描述 nginx 是否还原了真实客户端 IP（CDN / 反向代理场景）。
type RealIPInfo struct {
	// Checked 表示是否真的读到了 nginx 配置（没装 nginx 时为 false，不能当成"没配"）。
	Checked    bool     `json:"checked"`
	Configured bool     `json:"configured"`
	SetRealIP  bool     `json:"set_real_ip_from"`
	RealIPHead bool     `json:"real_ip_header"`
	Files      []string `json:"files,omitempty"`
}

var (
	realIPFromRe = regexp.MustCompile(`(?m)^\s*set_real_ip_from\s+\S+;`)
	realIPHeadRe = regexp.MustCompile(`(?m)^\s*real_ip_header\s+\S+;`)
)

// DetectRealIP 扫描 nginx 配置，判断是否配了 set_real_ip_from / real_ip_header。
//
// 未配置时 fail2ban 看到的全是 CDN 回源地址：一旦达到阈值封的就是整个 CDN，
// 等于对所有用户拒绝服务。只读文件，不动 nginx 配置。
func DetectRealIP(roots ...string) RealIPInfo {
	if len(roots) == 0 {
		roots = []string{"/etc/nginx/nginx.conf", "/etc/nginx/conf.d", "/etc/nginx/sites-enabled"}
	}
	var info RealIPInfo
	seen := map[string]bool{}
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || seen[path] {
				return nil
			}
			seen[path] = true
			b, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			info.Checked = true
			s := string(b)
			from := realIPFromRe.MatchString(s)
			head := realIPHeadRe.MatchString(s)
			if !from && !head {
				return nil
			}
			info.SetRealIP = info.SetRealIP || from
			info.RealIPHead = info.RealIPHead || head
			if len(info.Files) < 10 {
				info.Files = append(info.Files, path)
			}
			return nil
		})
	}
	info.Configured = info.SetRealIP && info.RealIPHead
	return info
}

// DefaultLogPath 是 fail2ban 的日志路径（Debian/Ubuntu 与 RHEL 系一致）。
const DefaultLogPath = "/var/log/fail2ban.log"

// BanEvent 是一次封禁命中（时间 / jail / 已脱敏 IP）。
//
// 刻意不返回原始日志行：管理台可能被非安全团队访问，整行会带出内网地址与端口。
type BanEvent struct {
	Time string `json:"time"`
	Jail string `json:"jail"`
	IP   string `json:"ip"`
}

// fail2ban 的日志前缀会用空格把模块名补齐（"fail2ban.actions        [3472]:"），
// 所以这里一律用 \s+，不能写死单个空格。
var banLineRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ \S+\s+\[\d+\]: NOTICE\s+\[([^\]]+)\] (?:Restore )?Ban (\S+)`)

// RecentBans 读 fail2ban.log 末尾，返回最近 limit 次封禁（IP 已脱敏）。
func RecentBans(path string, limit int) ([]BanEvent, error) {
	if path == "" {
		path = DefaultLogPath
	}
	if limit <= 0 {
		limit = 20
	}
	b, err := tailBytes(path, 1<<20)
	if err != nil {
		return nil, err
	}
	var out []BanEvent
	for _, line := range strings.Split(string(b), "\n") {
		m := banLineRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		out = append(out, BanEvent{Time: m[1], Jail: m[2], IP: MaskIP(m[3])})
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

// BansInWindow 统计 [start, end) 时间窗口内的封禁事件：封禁次数与去重 IP 数。
//
// IP 已脱敏（与 RecentBans 一致），避免把内网地址带进报告。
// 封禁事件只来自 fail2ban.log（f2b 不写审计），所以报告里的"拦截了多少 IP 的多少次
// 攻击"必须走这里，不能从 audit.jsonl 数。
func BansInWindow(path string, start, end time.Time) (total int, uniqueIPs int, err error) {
	if path == "" {
		path = DefaultLogPath
	}
	b, err := tailBytes(path, 1<<20)
	if err != nil {
		return 0, 0, err
	}
	seen := map[string]struct{}{}
	for _, line := range strings.Split(string(b), "\n") {
		m := banLineRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		ts, perr := time.Parse("2006-01-02 15:04:05", m[1])
		if perr != nil {
			continue
		}
		if ts.Before(start) || !ts.Before(end) {
			continue
		}
		total++
		seen[MaskIP(m[3])] = struct{}{}
	}
	return total, len(seen), nil
}

// MaskIP 把 IP 脱敏成"网段可见、主机不可见"的形式。
func MaskIP(ip string) string {
	p := net.ParseIP(strings.TrimSpace(ip))
	if p == nil {
		return "***"
	}
	if v4 := p.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.x", v4[0], v4[1], v4[2])
	}
	parts := strings.Split(p.String(), ":")
	if len(parts) >= 2 {
		return parts[0] + ":" + parts[1] + ":****"
	}
	return "****"
}

// Unban 解封一个 IP：走 fail2ban-client set <jail> unbanip。
func Unban(jail, ip string) (string, error) {
	jail = strings.TrimSpace(jail)
	ip = strings.TrimSpace(ip)
	if !nameRe.MatchString(jail) {
		return "", fmt.Errorf("jail 名非法: %q", jail)
	}
	if net.ParseIP(ip) == nil {
		return "", fmt.Errorf("IP 非法: %q", ip)
	}
	return client("set", jail, "unbanip", ip)
}

// NftTables 列出 nft 里属于 fail2ban 的表（f2b-*），用于装后/启用后自检。
//
// 注意：表只在真正发生封禁后才出现，空列表不等于配置错误。
func NftTables() ([]string, error) {
	out, err := exec.Command("nft", "list", "tables").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("nft list tables 失败: %v: %s", err, strings.TrimSpace(string(out)))
	}
	var ts []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "table ") {
			continue
		}
		fields := strings.Fields(line)
		if strings.HasPrefix(fields[len(fields)-1], "f2b-") {
			ts = append(ts, line)
		}
	}
	return ts, nil
}

// DryRunTail 与 DryRun 相同，但只回放日志末尾 maxBytes（默认 2MiB）。
//
// 大 access.log 整份回放要跑几分钟，而"规则能不能匹配"只看最近一段就够；
// 启用前的闸门不该把管理台卡死。
func DryRunTail(logPath, filter string, maxBytes int64) (DryRunResult, error) {
	if maxBytes <= 0 {
		maxBytes = 2 << 20
	}
	tmp, err := os.CreateTemp("", "secops-f2b-tail-*.log")
	if err != nil {
		return DryRunResult{}, err
	}
	name := tmp.Name()
	tmp.Close()
	defer os.Remove(name)
	if err := copyTail(logPath, name, maxBytes); err != nil {
		return DryRunResult{}, err
	}
	return DryRun(name, filter)
}

func copyTail(src, dst string, maxBytes int64) error {
	b, err := tailBytes(src, maxBytes)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}

// tailBytes 读文件末尾 maxBytes；被截断时丢掉不完整的首行。
func tailBytes(path string, maxBytes int64) ([]byte, error) {
	in, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return nil, err
	}
	start := int64(0)
	if st.Size() > maxBytes {
		start = st.Size() - maxBytes
	}
	if _, err := in.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}
	br := bufio.NewReader(in)
	if start > 0 {
		if _, err := br.ReadString('\n'); err != nil && err != io.EOF {
			return nil, err
		}
	}
	return io.ReadAll(br)
}
