// Package f2b 封装 fail2ban：模板渲染、状态读取、规则干跑校验。
//
// 版本现实（见方案 §2.4）：Ubuntu 22.04≈0.11.x、Debian 12=1.0.2、上游 1.1.x。
// 本包只依赖 fail2ban-client 的文本输出，不依赖 Python 内部 API，因此跨版本可用；
// 但输出格式有差异，解析做了容错。
package f2b

import (
	"context"
	"fmt"
	"os"
	"os/exec"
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
	Enabled  bool   `json:"enabled"`
	// Desc 是给管理台看的一句用途说明：具体到"看哪份日志、命中什么行为"，
	// 不写"安全防护"这类空话。不参与渲染，只随模板列表回显。
	Desc string `json:"desc,omitempty"`
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)

// Validate 做参数硬校验（数值太离谱会直接导致"封所有人"或"永不封"）。
func (p Params) Validate() error {
	if !nameRe.MatchString(p.Name) {
		return fmt.Errorf("jail 名非法（只允许小写字母数字 _ . -）: %q", p.Name)
	}
	if p.Filter == "" {
		return fmt.Errorf("filter 不能为空")
	}
	if p.LogPath == "" {
		return fmt.Errorf("logpath 不能为空")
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
	if err := t.Execute(&b, tmplData{P: p, Now: now}); err != nil {
		return "", err
	}
	return b.String(), nil
}

// Templates 是内置模板库。
//
// 8 个基础模板复用 fail2ban 上游 filter（sshd / nginx-* / postfix-sasl / mysqld-auth）；
// 3 个 nginx-secops-* 是自建 filter（上游没有对应规则），filter 定义见 Filters()，
// 必须随 jail 一起落到 /etc/fail2ban/filter.d，否则 fail2ban 会因为找不到 filter 而启动失败。
func Templates() map[string]Params {
	return map[string]Params{
		"sshd": {Name: "sshd", Filter: "sshd", LogPath: "/var/log/auth.log",
			MaxRetry: 5, FindTime: 600, BanTime: 3600, Port: "ssh", Enabled: true,
			Desc: "auth.log 里同一 IP 10 分钟内 5 次 sshd 认证失败（Failed password / Invalid user）→ 只封 22 端口 1 小时"},
		"sshd-ddos": {Name: "sshd-ddos", Filter: "sshd-ddos", LogPath: "/var/log/auth.log",
			MaxRetry: 20, FindTime: 300, BanTime: 7200, Port: "ssh", Enabled: false,
			Desc: "auth.log 里 5 分钟内失败 ≥20 次的 SSH 密集爆破（含同一 IP 轮换用户名）→ 封 2 小时；需发行版自带 filter.d/sshd-ddos.conf"},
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
		"postfix-sasl": {Name: "postfix-sasl", Filter: "postfix-sasl",
			LogPath: "/var/log/mail.log", MaxRetry: 5, FindTime: 600, BanTime: 7200, Port: "smtp,ssmtp", Enabled: false,
			Desc: "mail.log 里 Postfix SASL 认证失败（\"SASL LOGIN authentication failed\"）→ 10 分钟 5 次封 2 小时，25/465"},
		"mysql-auth": {Name: "mysql-auth", Filter: "mysqld-auth",
			LogPath: "/var/log/mysql/error.log", MaxRetry: 5, FindTime: 600, BanTime: 3600, Port: "3306", Enabled: false,
			Desc: "MySQL error.log 里登录失败（\"Access denied for user\"）→ 10 分钟 5 次封 1 小时，只封 3306"},

		// --- 自建：漏扫路径指纹（长封，置信度高）---
		"nginx-secops-scan": {Name: "nginx-secops-scan", Filter: "nginx-secops-scan",
			LogPath: "/var/log/nginx/access.secops.log", MaxRetry: 6, FindTime: 300, BanTime: 86400,
			Port: "http,https", Action: "nftables-multiport", Enabled: false,
			Desc: "自建：access.secops.log 里漏扫指纹（/.env、/.git/config、/actuator、/swagger-ui、/nacos 等返回 4xx/5xx）→ 5 分钟 6 次封 24 小时"},
		// --- 自建：蜜罐禁区（maxretry=1，零误报，超长封）---
		"nginx-secops-trap": {Name: "nginx-secops-trap", Filter: "nginx-secops-trap",
			LogPath: "/var/log/nginx/secops-trap.log", MaxRetry: 1, FindTime: 86400, BanTime: 2592000,
			Port: "http,https", Action: "nftables-multiport", Enabled: false,
			Desc: "自建：secops-trap.log 里蜜罐禁区被访问（/secops-trap、/.secops-canary；正常用户与善意爬虫都不该碰）→ 命中 1 次即封 30 天"},
		// --- 自建：伪造/低级 UA（短封，只做降噪）---
		"nginx-secops-badbot": {Name: "nginx-secops-badbot", Filter: "nginx-secops-badbot",
			LogPath: "/var/log/nginx/access.secops.log", MaxRetry: 10, FindTime: 600, BanTime: 3600,
			Port: "http,https", Action: "nftables-multiport", Enabled: false,
			Desc: "自建：access.secops.log 里扫描器 UA（sqlmap、nikto、nuclei、zgrab、python-requests 等）拿到 4xx → 10 分钟 10 次封 1 小时（UA 可伪造，只做降噪）"},
	}
}

// Filters 返回自建 filter 的定义（需写入 /etc/fail2ban/filter.d/<name>.conf）。
//
// 共同前提：nginx 必须使用含 "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" 的
// log_format（见 README 的 log_format secops），否则正则会匹配不到。
func Filters() map[string]string {
	return map[string]string{
		"nginx-secops-scan": `# secops：漏扫路径/扩展名指纹
# 只匹配 4xx/5xx：正常业务 URL 即使带 .zip/.sql 参数也不会被误判（真被误判也会因状态码 200 被排除）
[Definition]
failregex = ^<HOST> - .* "(?:GET|POST|HEAD|PUT) [^"]*(?:/\.env|/\.git/config|/wp-login\.php|/xmlrpc\.php|/phpmyadmin|/phpinfo\.php|/\.ssh/|/actuator(?:/|\?|"|$)|/console|/manager/html|/swagger-ui|/v2/api-docs|/druid|/nacos|/solr/|/_ignition|/telescope|/vendor/phpunit|/cgi-bin/|/\.DS_Store)[^"]*" (?:400|403|404|405|500)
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
# 刻意不含 curl/wget/python-requests 之外的通用客户端？——已含 python-requests 与 Go-http-client，
# 但监控探针常用这两者，务必把探针 IP 写进 jail 的 ignoreip，或先用 --dry-run 观察命中。
[Definition]
failregex = ^<HOST> - .*"[^"]*" (?:400|401|403|404|405|444|499|500|502|503) \d+ "[^"]*" "(?:sqlmap|nikto|nuclei|Nuclei|Xray|xray|Acunetix|awvs|Nessus|masscan|zgrab|gobuster|ffuf|dirsearch|WPScan|wpscan|python-requests|Go-http-client|libwww-perl|ZmEu)[^"]*"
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
	Matched int `json:"matched"`
	Missed  int `json:"missed"`
	Raw     string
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
	out, err = client("reload")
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
