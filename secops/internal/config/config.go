// Package config 负责加载与校验 secops 的配置。
//
// 为什么用 JSON 而不是 YAML：项目约束是"无 cgo + 可离线交叉编译、尽量少依赖"，
// 因此配置读写只用 encoding/json，不为 YAML 再引入一份解析器。
package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"secops/internal/scansched"
)

// headerNameRE 是 RFC 7230 的 token 子集：够用且能挡住换行注入。
var headerNameRE = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// Feed 是一个情报源。
type Feed struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	License string `json:"license"`
	AuthKey string `json:"auth_key,omitempty"`
	// AuthHeader 指定 auth_key 放进哪个请求头。留空=同时带 Auth-Key 与 Authorization
	// （abuse.ch 用 Auth-Key；AbuseIPDB 用 Key；不同源不一样，写死任何一个都会漏）。
	AuthHeader string `json:"auth_header,omitempty"`
	// RegisterURL 是"这个源要自备 key"时的注册页；管理台据此显示注册入口。
	// 留空=不需要 key（如 Spamhaus DROP）。
	RegisterURL string `json:"register_url,omitempty"`
	// Accept 覆盖 Accept 头。文本源必须显式要 text/plain，否则多数 API 默认回 JSON，
	// 一行一个 IP 的解析器就全废了。
	Accept  string `json:"accept,omitempty"`
	Enabled bool   `json:"enabled"`
	// MinIntervalMinutes 刷新下限，防止把对方 CDN 打爆（abuse.ch 明确有 fair use 配额）
	MinIntervalMinutes int `json:"min_interval_minutes"`
}

// Config 是主配置。
type Config struct {
	Root      string `json:"root"`
	APISocket string `json:"api_socket"`

	Web struct {
		// Listen 必须保持 127.0.0.1：对外暴露应交给 nginx/caddy + mTLS
		Listen    string `json:"listen"`
		StaticDir string `json:"static_dir"`
		// TokenFile 是 Bearer 令牌文件；仅在 BearerEnabled=true 时读取。
		TokenFile string `json:"token_file"`
		// UsersFile 是管理台账号库（只存密码哈希，0600）。首次初始化由 /setup 写入。
		UsersFile string `json:"users_file"`
		// SessionTTLMinutes 是浏览器会话有效期（默认 480 分钟 = 8 小时）。
		SessionTTLMinutes int `json:"session_ttl_minutes"`
		// BearerEnabled 默认 false：浏览器走用户名密码登录，脚本可显式开启 Bearer。
		BearerEnabled bool `json:"bearer_enabled"`
		// CookieSecure 置 true 时会话 Cookie 带 Secure（经 nginx/caddy 提供 HTTPS 时开启）。
		CookieSecure bool `json:"cookie_secure"`
	} `json:"web"`

	API struct {
		AllowUIDs  []int  `json:"allow_uids"`
		SocketMode string `json:"socket_mode"`
	} `json:"api"`

	Firewall struct {
		Backend string `json:"backend"` // auto|nft|ipset
		Table   string `json:"table"`
	} `json:"firewall"`

	Guard struct {
		// ConfirmSeconds 危险变更的确认窗口；超时自动回滚（iptables-apply 同款思路）
		ConfirmSeconds int `json:"confirm_seconds"`
		// EmergencyTTLHours 应急白名单有效期（救火通道，过期自动消失）
		EmergencyTTLHours int      `json:"emergency_ttl_hours"`
		RescueIPs         []string `json:"rescue_ips"`
		// ReconcileSeconds 巡检间隔：表被清掉/重启丢规则时自动恢复；0 = 关闭巡检
		ReconcileSeconds int `json:"reconcile_seconds"`
	} `json:"guard"`

	Suggest struct {
		// Enabled 是否周期扫描容器暴露面并生成"待确认"建议（只提示，不改规则）
		Enabled     bool `json:"enabled"`
		ScanSeconds int  `json:"scan_seconds"`
		// AutoAddIfaces 默认 false。开启后，docker 网络新建/重建产生的"新网桥"建议会被
		// daemon 自动接受（仍写 overlay 并走 60s 确认窗口，不确认照样自动回滚）。
		// 只对 new_iface 生效；端口、host 网络、CNI 永远要人点。
		AutoAddIfaces bool `json:"auto_add_ifaces,omitempty"`
	} `json:"suggest"`

	AV struct {
		Enabled         bool     `json:"enabled"`
		ClamdSocket     string   `json:"clamd_socket"`
		QuarantineDir   string   `json:"quarantine_dir"`
		ScanRoots       []string `json:"scan_roots"`
		ExcludeDirs     []string `json:"exclude_dirs"`
		ScanConcurrency int      `json:"scan_concurrency"`
		MaxFileSizeMB   int      `json:"max_file_size_mb"`
		Action          string   `json:"action"` // quarantine|delete|alert（默认 quarantine）

		// 定时全盘扫描：At 支持 "HH:MM"（每天）或 "SUN 03:00"（每周）。
		// Roots 留空则回退 scan_roots；全盘扫描默认每周日 03:00。
		FullScanEnabled bool     `json:"full_scan_enabled"`
		FullScanAt      string   `json:"full_scan_at"`
		FullScanRoots   []string `json:"full_scan_roots,omitempty"`

		// 增量扫描：只扫 mtime 在上次游标之后的文件，默认每 10 分钟一次。
		// Roots 留空则回退 full_scan_roots / scan_roots；建议只写常被写入的目录。
		IncrementalEnabled bool     `json:"incremental_enabled"`
		IncrementalMinutes int      `json:"incremental_minutes"`
		IncrementalRoots   []string `json:"incremental_roots,omitempty"`

		// AlertChannels 命中后的即时告警通道（mail|webhook）。
		// 留空 = 按 notify 里已配置的通道自动选择（配了 webhook 就发 webhook，配了 SMTP 就发邮件）。
		AlertChannels []string `json:"alert_channels,omitempty"`
	} `json:"av"`

	Intel struct {
		Feeds           []Feed `json:"feeds"`
		IntervalMinutes int    `json:"interval_minutes"`
		// MinPrefixBits 拒绝比该长度更短的前缀（防止一个 /0 把全网封掉）
		MinPrefixBits int `json:"min_prefix_bits"`
	} `json:"intel"`

	Geo struct {
		// Enabled 是管理台的 GeoIP 总开关；nil 表示沿用出厂默认（开启）。
		// 用指针是为了兼容老配置文件里没有这个字段：json.Unmarshal 到 Default()
		// 的副本时，缺失字段会保留默认值，不会被零值 false 误关掉。
		Enabled *bool `json:"enabled,omitempty"`
		// Source 是数据源：auto（自动）|maxmind（在线下载 GeoLite2）|local（本地 CSV）。
		Source      string   `json:"source,omitempty"`
		DataFile    string   `json:"data_file"`
		Mode        string   `json:"mode"` // deny-only|allow-only
		Countries   []string `json:"countries"`
		Provinces   []string `json:"provinces"`
		Granularity string   `json:"granularity"` // country|province
	} `json:"geo"`

	F2B struct {
		Enabled   bool   `json:"enabled"`
		JailDir   string `json:"jail_dir"`
		FilterDir string `json:"filter_dir"`
	} `json:"f2b"`

	// AI 是 AI 规则工厂的模型接入配置。
	//
	// 刻意不提供 api_key 字段：key 只允许来自环境变量（KeyEnv）或仓库外文件
	// （KeyFile，建议 0600），这样 config.json 可以安全地进版本库。
	AI struct {
		// Enabled 默认 false。未显式开启时 ai 子命令直接拒绝，避免误把日志发到外部。
		Enabled bool `json:"enabled"`
		// Endpoint 是完整的 OpenAI Chat Completions 兼容地址。
		// 讯飞星火 MaaS 用 https://spark-api-open.xf-yun.com/v2/chat/completions。
		Endpoint string `json:"endpoint"`
		Model    string `json:"model"`
		// KeyFile 是 key 文件路径（仓库外，建议 0600）。
		KeyFile string `json:"key_file"`
		// KeyEnv 是 key 环境变量名；非空且已设置时优先于 KeyFile。
		KeyEnv         string `json:"key_env"`
		TimeoutSeconds int    `json:"timeout_seconds"`
		MaxTokens      int    `json:"max_tokens"`
	} `json:"ai"`

	Notify struct {
		SMTPHost     string   `json:"smtp_host"`
		SMTPPort     int      `json:"smtp_port"`
		SMTPUser     string   `json:"smtp_user"`
		SMTPPassword string   `json:"smtp_password"`
		From         string   `json:"from"`
		To           []string `json:"to"`
		Webhook      string   `json:"webhook"`
	} `json:"notify"`

	// Report 是运行日报/周报/月报的全局开关与归档策略。
	//
	// 某个报告"发不发、发给谁、几点发"不放在这里，而放在运行期文件
	// <root>/report-plan.json（Web 管理台可改、变更进审计）。理由与 overlay.json 同源：
	// config.json 是人的声明（含 SMTP 凭据与字段注释），程序不该回写它。
	// 这里只放跨报告共用的三项。
	Report struct {
		Enabled bool `json:"enabled"`
		// Timezone 决定"08:30"是哪个时区的 08:30；留空 = 跟随系统本地时区
		Timezone string `json:"timezone,omitempty"`
		// KeepDays 归档保留天数（默认 90；0 表示不自动清理）
		KeepDays int `json:"keep_days"`
		// AllowPlainSMTP 显式允许 25 端口明文投递。默认 false：报告含主机名、
		// 端口暴露面与拓扑线索，明文 SMTP 等于把它们写在公网上。
		AllowPlainSMTP bool `json:"allow_plain_smtp,omitempty"`
	} `json:"report"`
}

// Default 返回一份可直接跑起来的默认配置。
func Default() *Config {
	c := &Config{Root: "/var/lib/secops", APISocket: "/run/secops/api.sock"}
	c.Web.Listen = "127.0.0.1:8443"
	c.Web.StaticDir = "/usr/share/secops/web"
	c.Web.TokenFile = "/etc/secops/web.token"
	c.Web.UsersFile = DefaultRoot + "/web/users.json"
	c.Web.SessionTTLMinutes = 480
	c.Web.BearerEnabled = false
	c.API.SocketMode = "0660"
	c.API.AllowUIDs = []int{0}
	c.Firewall.Backend = "auto"
	c.Firewall.Table = "secops"
	c.Guard.ConfirmSeconds = 60
	c.Guard.EmergencyTTLHours = 24
	c.Guard.ReconcileSeconds = 30
	c.Suggest.Enabled = true
	c.Suggest.ScanSeconds = 60
	c.AV.Enabled = true
	c.AV.ClamdSocket = "/var/run/clamav/clamd.ctl"
	c.AV.QuarantineDir = "/var/lib/secops/quarantine"
	c.AV.ScanRoots = []string{"/"}
	c.AV.ExcludeDirs = []string{"/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/clamav", "/var/lib/docker/overlay2", "/var/lib/secops"}
	c.AV.ScanConcurrency = 4
	c.AV.MaxFileSizeMB = 100
	c.AV.Action = "quarantine"
	c.AV.FullScanEnabled = true
	c.AV.FullScanAt = "SUN 03:00"
	c.AV.IncrementalEnabled = true
	c.AV.IncrementalMinutes = 10
	// 增量只扫常写目录：全盘每 10 分钟跑一次会拖垮磁盘；首次全盘由 full_scan 覆盖。
	c.AV.IncrementalRoots = []string{"/home", "/root", "/tmp", "/var/www", "/opt", "/srv", "/usr/local"}
	// 留空 = 自动选择已经配置好传输的通道，避免默认配置下每次都报"邮件/ webhook 没配"。
	c.AV.AlertChannels = nil
	c.Intel.IntervalMinutes = 15
	c.Intel.MinPrefixBits = 8
	geoOn := true
	c.Geo.Enabled = &geoOn
	c.Geo.Source = "auto"
	c.Geo.Mode = "deny-only"
	c.Geo.Granularity = "country"
	c.F2B.Enabled = true
	c.F2B.JailDir = "/etc/fail2ban/jail.d"
	c.F2B.FilterDir = "/etc/fail2ban/filter.d"
	// AI 规则工厂默认关闭；endpoint 预置讯飞星火 MaaS（OpenAI 兼容路径），
	// 模型名需按账号实际开通的版本改。key 不在配置里，见 AIKey()。
	c.AI.Enabled = false
	c.AI.Endpoint = "https://spark-api-open.xf-yun.com/v2/chat/completions"
	c.AI.Model = "generalv3.5"
	c.AI.KeyFile = "/etc/secops/ai.key"
	c.AI.KeyEnv = "SECOPS_AI_KEY"
	c.AI.TimeoutSeconds = 30
	c.AI.MaxTokens = 1024
	c.Report.Enabled = true
	c.Report.KeepDays = 90
	return c
}

// Load 读取配置文件；不存在时返回默认配置（不落盘）。
func Load(path string) (*Config, error) {
	c := Default()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("配置解析失败 %s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

var tableRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,32}$`)

// Validate 做硬校验。原则：宁可拒绝启动，也不要带着危险配置跑起来。
func (c *Config) Validate() error {
	if c.Root == "" {
		return fmt.Errorf("root 不能为空")
	}
	if !tableRe.MatchString(c.Firewall.Table) {
		return fmt.Errorf("firewall.table 非法（只允许字母数字 _ . -，≤32）: %q", c.Firewall.Table)
	}
	switch c.Firewall.Backend {
	case "auto", "nft", "ipset":
	default:
		return fmt.Errorf("firewall.backend 必须是 auto|nft|ipset: %q", c.Firewall.Backend)
	}
	switch c.AV.Action {
	case "quarantine", "alert":
	case "delete":
		// 允许，但执行层强制叠加保护：系统目录永不删除（见 av.Decide）
	default:
		return fmt.Errorf("av.action 必须是 quarantine|delete|alert: %q", c.AV.Action)
	}
	if c.AV.FullScanEnabled {
		if _, err := scansched.Parse(c.AV.FullScanAt); err != nil {
			return fmt.Errorf("av.full_scan_at 无效: %w", err)
		}
	}
	if c.AV.IncrementalEnabled && (c.AV.IncrementalMinutes < 1 || c.AV.IncrementalMinutes > 1440) {
		return fmt.Errorf("av.incremental_minutes 必须在 1..1440")
	}
	for _, ch := range c.AV.AlertChannels {
		switch ch {
		case "mail", "webhook":
		default:
			return fmt.Errorf("av.alert_channels 只支持 mail|webhook: %q", ch)
		}
	}
	if c.Guard.ConfirmSeconds < 10 {
		return fmt.Errorf("guard.confirm_seconds 不能小于 10（太小会导致正常变更被误回滚）")
	}
	if c.Suggest.Enabled && (c.Suggest.ScanSeconds < 10 || c.Suggest.ScanSeconds > 3600) {
		return fmt.Errorf("suggest.scan_seconds 必须在 10..3600")
	}
	if c.Guard.ReconcileSeconds < 0 || c.Guard.ReconcileSeconds > 600 {
		return fmt.Errorf("guard.reconcile_seconds 必须在 0..600（0 = 关闭巡检）")
	}
	if c.Guard.ConfirmSeconds > 600 {
		return fmt.Errorf("guard.confirm_seconds 不能大于 600")
	}
	if c.Intel.MinPrefixBits < 1 || c.Intel.MinPrefixBits > 32 {
		return fmt.Errorf("intel.min_prefix_bits 必须在 1..32: %d", c.Intel.MinPrefixBits)
	}
	if c.Geo.Enabled == nil {
		on := true
		c.Geo.Enabled = &on
	}
	if c.Geo.Source == "" {
		c.Geo.Source = "auto"
	}
	switch c.Geo.Source {
	case "auto", "maxmind", "local":
	default:
		return fmt.Errorf("geo.source 必须是 auto|maxmind|local: %q", c.Geo.Source)
	}
	if c.Geo.Mode == "" {
		c.Geo.Mode = "deny-only"
	}
	switch c.Geo.Mode {
	case "deny-only", "allow-only":
	default:
		return fmt.Errorf("geo.mode 必须是 deny-only|allow-only: %q", c.Geo.Mode)
	}
	if c.Report.KeepDays < 0 || c.Report.KeepDays > 3650 {
		return fmt.Errorf("report.keep_days 必须在 0..3650（0 = 不清理）")
	}
	if c.Report.Timezone != "" {
		if _, err := time.LoadLocation(c.Report.Timezone); err != nil {
			return fmt.Errorf("report.timezone 无效（应为 IANA 名称如 Asia/Shanghai）: %q", c.Report.Timezone)
		}
	}
	for i, f := range c.Intel.Feeds {
		if f.Name == "" || f.URL == "" {
			return fmt.Errorf("intel.feeds[%d] 缺少 name/url", i)
		}
		if !strings.HasPrefix(f.URL, "http://") && !strings.HasPrefix(f.URL, "https://") && !strings.HasPrefix(f.URL, "file://") {
			return fmt.Errorf("intel.feeds[%d] 只允许 http(s)/file: %q", i, f.URL)
		}
		if f.RegisterURL != "" && !strings.HasPrefix(f.RegisterURL, "https://") && !strings.HasPrefix(f.RegisterURL, "http://") {
			return fmt.Errorf("intel.feeds[%d] register_url 只允许 http(s): %q", i, f.RegisterURL)
		}
		// 头名与头值都会进 HTTP 请求，绝不能带 CR/LF（否则是响应拆分/请求注入）
		if f.AuthHeader != "" && !headerNameRE.MatchString(f.AuthHeader) {
			return fmt.Errorf("intel.feeds[%d] auth_header 非法（只允许字母数字和连字符）: %q", i, f.AuthHeader)
		}
		if strings.ContainsAny(f.Accept, "\r\n") {
			return fmt.Errorf("intel.feeds[%d] accept 含换行", i)
		}
	}
	if c.AI.TimeoutSeconds == 0 {
		c.AI.TimeoutSeconds = 30
	}
	if c.AI.MaxTokens == 0 {
		c.AI.MaxTokens = 1024
	}
	if c.AI.KeyEnv == "" {
		c.AI.KeyEnv = "SECOPS_AI_KEY"
	}
	if c.AI.TimeoutSeconds < 5 || c.AI.TimeoutSeconds > 120 {
		return fmt.Errorf("ai.timeout_seconds 必须在 5..120")
	}
	if c.AI.MaxTokens < 64 || c.AI.MaxTokens > 8192 {
		return fmt.Errorf("ai.max_tokens 必须在 64..8192")
	}
	// key 文件路径按 Linux 目标机校验（斜杠语义）；filepath 在 Windows 上会误判。
	if c.AI.KeyFile != "" && !path.IsAbs(c.AI.KeyFile) {
		return fmt.Errorf("ai.key_file 必须是绝对路径（且放在仓库外）: %q", c.AI.KeyFile)
	}
	if c.AI.Enabled {
		if c.AI.Model == "" {
			return fmt.Errorf("ai.enabled=true 时必须配置 ai.model")
		}
		u, err := url.Parse(c.AI.Endpoint)
		if err != nil || u.Host == "" {
			return fmt.Errorf("ai.endpoint 不是合法 URL: %q", c.AI.Endpoint)
		}
		if u.User != nil {
			return fmt.Errorf("ai.endpoint 不允许携带用户名/密码")
		}
		switch u.Scheme {
		case "https":
		case "http":
			// 仅允许回环 http（本地桩服务）；把日志发到明文公网等于泄露。
			host := u.Hostname()
			ip := net.ParseIP(host)
			if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
				return fmt.Errorf("ai.endpoint 的 http 只允许回环地址（本地桩服务），当前 %q；生产必须 https", c.AI.Endpoint)
			}
		default:
			return fmt.Errorf("ai.endpoint 必须是 https（或回环 http）: %q", c.AI.Endpoint)
		}
	}
	if c.Web.UsersFile == "" {
		c.Web.UsersFile = DefaultRoot + "/web/users.json"
	}
	if c.Web.SessionTTLMinutes == 0 {
		c.Web.SessionTTLMinutes = 480
	}
	if c.Web.SessionTTLMinutes < 5 || c.Web.SessionTTLMinutes > 10080 {
		return fmt.Errorf("web.session_ttl_minutes 必须在 5..10080（7 天）之间")
	}
	// 管理面绝不直接监听公网：对外暴露必须走 nginx/caddy + mTLS + 额外认证
	if c.Web.Listen != "" {
		host, _, err := net.SplitHostPort(c.Web.Listen)
		if err != nil {
			return fmt.Errorf("web.listen 格式错误（应为 host:port）: %q", c.Web.Listen)
		}
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("web.listen 必须只监听回环地址（127.0.0.1 / [::1]），当前 %q", host)
		}
	}
	return nil
}

// GeoEnabled 返回 GeoIP 总开关（缺省为开）。
func (c *Config) GeoEnabled() bool { return c.Geo.Enabled == nil || *c.Geo.Enabled }

// AIKey 解析模型 key：环境变量优先，其次仓库外的 0600 文件。
//
// 任何"把 key 写进 config.json"的路径都不存在；缺失时返回可操作的中文错误，
// 而不是拿空 key 去请求、让上游回一个含糊的 401。
func (c *Config) AIKey() (string, error) {
	if c.AI.KeyEnv != "" {
		if v := strings.TrimSpace(os.Getenv(c.AI.KeyEnv)); v != "" {
			return cleanKey(v, "环境变量 "+c.AI.KeyEnv)
		}
	}
	if c.AI.KeyFile == "" {
		return "", fmt.Errorf("缺少模型 key：请设置环境变量 %s，或配置 ai.key_file（仓库外、0600）", c.AI.KeyEnv)
	}
	st, err := os.Stat(c.AI.KeyFile)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("缺少模型 key：环境变量 %s 未设置，且 key 文件 %s 不存在", c.AI.KeyEnv, c.AI.KeyFile)
		}
		return "", fmt.Errorf("读取 key 文件 %s 失败: %w", c.AI.KeyFile, err)
	}
	if st.IsDir() {
		return "", fmt.Errorf("ai.key_file 指向目录: %s", c.AI.KeyFile)
	}
	// Windows 的权限位语义不同，只在类 Unix 上做强校验。
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("key 文件 %s 权限过宽（%o），应为 0600（chmod 600 %s）", c.AI.KeyFile, st.Mode().Perm(), c.AI.KeyFile)
	}
	b, err := os.ReadFile(c.AI.KeyFile)
	if err != nil {
		return "", fmt.Errorf("读取 key 文件 %s 失败: %w", c.AI.KeyFile, err)
	}
	return cleanKey(string(b), "文件 "+c.AI.KeyFile)
}

func cleanKey(s, from string) (string, error) {
	k := strings.TrimSpace(s)
	if k == "" {
		return "", fmt.Errorf("模型 key 为空（来源：%s）", from)
	}
	if strings.ContainsAny(k, "\r\n") {
		return "", fmt.Errorf("模型 key 含换行（来源：%s），拒绝用于请求头", from)
	}
	if len(k) > 4096 {
		return "", fmt.Errorf("模型 key 异常过长（%d 字节，来源：%s）", len(k), from)
	}
	return k, nil
}

// DefaultRoot 是出厂数据根。Rebase 会把"仍挂在出厂根下"的绝对路径一并迁移，
// 这样同一份 config.json 既能用于生产，也能被 --root 指到临时目录做演练。
const DefaultRoot = "/var/lib/secops"

func (c *Config) Rebase(root string) {
	old := c.Root
	prefixes := []string{DefaultRoot, "/etc/secops"}
	if old != "" && old != DefaultRoot {
		prefixes = append([]string{old}, prefixes...)
	}
	// 前缀迁移是幂等的：路径本来就落在 root 下时，join 后不变。
	for _, p := range []*string{&c.AV.QuarantineDir, &c.Geo.DataFile, &c.Web.TokenFile, &c.Web.UsersFile} {
		for _, pre := range prefixes {
			if strings.HasPrefix(*p, pre) {
				*p = filepath.Join(root, strings.TrimPrefix(*p, pre))
				break
			}
		}
	}
	c.Root = root
	// socket 在 /run 下：非出厂根（即演练/测试）时一并迁移，避免无权限写 /run
	if root != DefaultRoot && strings.HasPrefix(c.APISocket, "/run/") {
		c.APISocket = filepath.Join(root, filepath.Base(c.APISocket))
	}
}

// Paths 是运行期用到的目录集合。
type Paths struct {
	Root        string
	StateDir    string
	SnapDir     string
	LogDir      string
	QuarDir     string
	PolicyDir   string
	PendingPath string
	StatePath   string
	AuditPath   string
}

// Paths 计算所有路径（不创建目录）。
func (c *Config) Paths() Paths {
	root := c.Root
	quar := c.AV.QuarantineDir
	if quar == "" {
		quar = filepath.Join(root, "quarantine")
	}
	return Paths{
		Root:        root,
		StateDir:    root,
		SnapDir:     filepath.Join(root, "snapshots"),
		LogDir:      filepath.Join(root, "log"),
		QuarDir:     quar,
		PolicyDir:   filepath.Join(root, "policy"),
		PendingPath: filepath.Join(root, "pending.json"),
		StatePath:   filepath.Join(root, "state.db"),
		AuditPath:   filepath.Join(root, "audit.jsonl"),
	}
}

// EnsureDirs 创建运行期目录（0750）。
func (p Paths) EnsureDirs() error {
	for _, d := range []string{p.StateDir, p.SnapDir, p.LogDir, p.QuarDir, p.PolicyDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}
	return nil
}
