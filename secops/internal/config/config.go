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

		// ScanYara 是第二个引擎（YARA webshell 规则）的开关：
		//   auto（默认）本机有 yara / yr 就用，没有就跳过并在结果里说明；
		//   on          显式要求用，缺引擎时扫描报错（但 ClamAV 结果照常返回）；
		//   off         不用。
		ScanYara string `json:"scan_yara,omitempty"`
		// YaraRulesDirs 是额外的自定义规则目录（内置 webshell 规则始终生效）。
		// 目录里的 *.yar / *.yara 会被逐个加载；编译失败会报出具体文件与行号。
		YaraRulesDirs []string `json:"yara_rules_dirs,omitempty"`

		// RealtimeEnabled 开启后由 secopsd 用 inotifywait 监控 RealtimeDirs，
		// 新文件写入/改名立刻送检（仍走同一套隔离/告警/审计）。
		RealtimeEnabled bool `json:"realtime_enabled,omitempty"`
		// RealtimeDirs 留空则回退 incremental_roots / full_scan_roots / scan_roots。
		RealtimeDirs []string `json:"realtime_dirs,omitempty"`
		// RealtimeExclude 是额外的排除目录（绝对路径），叠加在 exclude_dirs 上。
		RealtimeExclude []string `json:"realtime_exclude,omitempty"`
		// RealtimeDebounceMS 是同一文件的合并窗口（默认 1500ms），避免"写入过程中"反复送检。
		RealtimeDebounceMS int `json:"realtime_debounce_ms,omitempty"`
		// RealtimeMaxQueue 是待检队列上限（默认 512），超出丢弃并计数，防止把扫描队列打爆。
		RealtimeMaxQueue int `json:"realtime_max_queue,omitempty"`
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
		Cities      []string `json:"cities,omitempty"`
		ASNs        []int    `json:"asns,omitempty"`
		Granularity string   `json:"granularity"` // country|province|city
	} `json:"geo"`

	F2B struct {
		Enabled   bool   `json:"enabled"`
		JailDir   string `json:"jail_dir"`
		FilterDir string `json:"filter_dir"`
		// LogPath 是 fail2ban 运行日志；管理台"最近命中"读它（只展示脱敏后的 IP）。
		LogPath string `json:"log_path,omitempty"`
	} `json:"f2b"`

	// ScanWatch 是"可疑扫描识别"的常驻配置（由 secopsd 读取，只产出事件不改防火墙）。
	//
	// 判定口径见 internal/scanwatch：滑窗内请求量 + 4xx/5xx 占比，辅以请求间隔的
	// 变异系数（CV）。这里只放"看哪些日志、用什么阈值"，不放任何处置动作——
	// 本模块永远不写 nft、不调 fail2ban。
	ScanWatch struct {
		Enabled bool `json:"enabled"`
		// Logs 是 nginx access log 路径（支持多个；格式按 log_format secops / combined 解析）。
		Logs []string `json:"logs"`
		// LogFormat 只是给人看的假设（secops|combined）；两种格式共用同一解析器，留空=secops。
		LogFormat string `json:"log_format,omitempty"`
		// PollSeconds 是增量读取间隔（默认 10 秒）。
		PollSeconds int `json:"poll_seconds"`
		// WindowSeconds 是滑窗长度（默认 300 秒）。
		WindowSeconds int `json:"window_seconds"`
		// MinRequests 是窗口内请求总量下限（严格大于，默认 30）。
		MinRequests int `json:"min_requests"`
		// ErrorRatio 是 4xx+5xx 占比下限（严格大于，默认 0.8）。
		ErrorRatio float64 `json:"error_ratio"`
		// RhythmCV 是请求间隔变异系数上限（默认 0.25；越小越像机器）。
		RhythmCV float64 `json:"rhythm_cv"`
		// CooldownMinutes 是同 IP 同类事件的静默期（默认 30 分钟）。
		CooldownMinutes int `json:"cooldown_minutes"`
		// RDNS 为 true 时对事件 IP 做正反查，只标注信任等级，不封禁。
		RDNS bool `json:"rdns"`
		// ReadGzip 为 true 时顺带读取已轮转的 <log>.N.gz（logrotate 压缩后的历史段）。
		ReadGzip bool `json:"read_gzip"`
	} `json:"scanwatch"`

	// NetWatch 是网络层端口扫描识别（netwatch）的配置。
	//
	// 与 scanwatch 平级、互补：scanwatch 看 nginx access log（应用层），
	// netwatch 看 conntrack / nft 日志（网络层）。判定口径见 internal/netwatch：
	// 滑窗内同一源 IP 的连接数 > MinConns 且 覆盖的不同目标端口数 > MinPorts。
	// 同样只读、只产出可疑事件，不写 nft、不调 fail2ban。
	NetWatch struct {
		Enabled bool `json:"enabled"`
		// Source 是数据源类型：conntrack（读 /proc/net/nf_conntrack）或 nft-log（增量读 nft 日志文件）。
		Source string `json:"source,omitempty"`
		// NftLogPath 是 nft 日志文件路径（Source=nft-log 时使用）。
		NftLogPath string `json:"nft_log_path,omitempty"`
		// ConntrackPath 是 conntrack 文件路径（Source=conntrack 时使用；留空默认 /proc/net/nf_conntrack）。
		ConntrackPath string `json:"conntrack_path,omitempty"`
		// PollSeconds 是采集间隔（默认 10 秒）。
		PollSeconds int `json:"poll_seconds"`
		// WindowSeconds 是滑窗长度（默认 300 秒）。
		WindowSeconds int `json:"window_seconds"`
		// MinPorts 是窗口内不同目标端口数下限（严格大于，默认 20）。
		MinPorts int `json:"min_ports"`
		// MinConns 是窗口内连接总量下限（严格大于，默认 30）。
		MinConns int `json:"min_conns"`
		// Proto 是仅统计的协议（默认 tcp；空 = 全协议）。
		Proto string `json:"proto,omitempty"`
		// CooldownMinutes 是同 IP 静默期（默认 30 分钟）。
		CooldownMinutes int `json:"cooldown_minutes"`
		// RDNS 为 true 时对事件 IP 做正反查，只标注信任等级，不封禁。
		RDNS bool `json:"rdns"`
		// ReadGzip 为 true 时顺带读取已轮转的 <log>.N.gz（Source=nft-log 时有效）。
		ReadGzip bool `json:"read_gzip"`
	} `json:"netwatch"`

	// AI 是 AI 规则工厂的模型接入配置。
	//
	// 刻意不提供 api_key 字段：key 只允许来自管理台保存的 0600 运行期设置、
	// 环境变量（KeyEnv）或仓库外文件（KeyFile，建议 0600），
	// 这样 config.json 可以安全地进版本库。
	AI struct {
		// Enabled 默认 false。未显式开启时 ai 子命令直接拒绝，避免误把日志发到外部。
		Enabled bool `json:"enabled"`
		// Protocol 是上游协议：openai（OpenAI Chat Completions）、
		// spark（讯飞星火 MaaS，OpenAI 兼容）、custom（其他 OpenAI 兼容服务）。
		Protocol string `json:"protocol,omitempty"`
		// BaseURL 是服务根地址（不含 /chat/completions）；留空按 Protocol 用厂商默认。
		BaseURL string `json:"base_url,omitempty"`
		// Endpoint 是完整的 Chat Completions 兼容地址；留空由 BaseURL 派生。
		// 保留该字段只为兼容旧配置：新配置建议只写 protocol + base_url。
		Endpoint string `json:"endpoint,omitempty"`
		// Model 是默认模型名；留空时取 Models 第一项。
		Model string `json:"model,omitempty"`
		// Models 是可选模型列表（管理台表单维护）。
		Models []string `json:"models,omitempty"`
		// KeyFile 是 key 文件路径（仓库外，建议 0600）。
		KeyFile string `json:"key_file"`
		// KeyEnv 是 key 环境变量名。
		KeyEnv string `json:"key_env"`
		// KeyRuntime 是管理台保存的 key（数据目录 runtime-settings.json，0600）。
		// json:"-" 保证它永远不会被写进 config.json。
		KeyRuntime     string `json:"-"`
		TimeoutSeconds int    `json:"timeout_seconds"`
		MaxTokens      int    `json:"max_tokens"`
		// DailyAt 是每日自动预处理的触发时刻，格式 HH:MM 或 DOW HH:MM（如 "02:00"、"MON 03:00"）。
		DailyAt string `json:"daily_at,omitempty"`
		// LogSources 是每日任务要处理的日志源列表。
		LogSources []AILogSource `json:"log_sources,omitempty"`
		// ShadowMinutes 是确认启用后影子期时长（分钟），默认 30。
		ShadowMinutes int `json:"shadow_minutes,omitempty"`
		// MaxLines / TopClusters 复用 Options 的对应字段（0 = 默认值）。
		MaxLines    int `json:"max_lines,omitempty"`
		TopClusters int `json:"top_clusters,omitempty"`
	} `json:"ai"`

	Notify struct {
		SMTPHost     string   `json:"smtp_host"`
		SMTPPort     int      `json:"smtp_port"`
		SMTPUser     string   `json:"smtp_user"`
		SMTPPassword string   `json:"smtp_password"`
		From         string   `json:"from"`
		To           []string `json:"to"`
		Webhook      string   `json:"webhook"`
		// WebhookFormat 决定请求体结构（generic|wecom|dingtalk|feishu|slack）；
		// 留空 = generic，保持旧配置文件的行为不变。
		WebhookFormat string `json:"webhook_format,omitempty"`
		// WebhookKeyword 是钉钉"关键词"安全设置要匹配的词，默认 secops。
		WebhookKeyword string `json:"webhook_keyword,omitempty"`
		// WebhookSecret 是钉钉"加签"模式的密钥；只从 0600 运行期文件读，不写回 config.json。
		WebhookSecret string `json:"webhook_secret,omitempty"`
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

// AILogSource 描述一个每日任务要处理的日志源。
type AILogSource struct {
	Name    string `json:"name"`
	LogPath string `json:"log_path"`
	Hint    string `json:"hint,omitempty"`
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
	// 第二个引擎默认 auto：有 yara/yr 就用，没有就跳过（结果里说明原因）。
	c.AV.ScanYara = "auto"
	// 实时监控默认关闭：会常驻一个 inotifywait 进程，由用户显式打开。
	c.AV.RealtimeEnabled = false
	c.AV.RealtimeDebounceMS = 1500
	c.AV.RealtimeMaxQueue = 512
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
	c.F2B.LogPath = "/var/log/fail2ban.log"
	// 可疑扫描识别默认关闭：它常驻读 nginx access log，且被扫是常态，
	// 先由人在管理台确认日志路径/阈值再打开（打开后仍然只产出事件）。
	c.ScanWatch.Enabled = false
	c.ScanWatch.Logs = []string{"/var/log/nginx/access.secops.log"}
	c.ScanWatch.LogFormat = "secops"
	c.ScanWatch.PollSeconds = 10
	c.ScanWatch.WindowSeconds = 300
	c.ScanWatch.MinRequests = 30
	c.ScanWatch.ErrorRatio = 0.8
	c.ScanWatch.RhythmCV = 0.25
	c.ScanWatch.CooldownMinutes = 30
	c.ScanWatch.RDNS = false
	c.ScanWatch.ReadGzip = false
	// NetWatch 默认关闭：需要 conntrack 或 nft 日志支持，先由人确认数据源与阈值再打开。
	c.NetWatch.Enabled = false
	c.NetWatch.Source = "conntrack"
	c.NetWatch.NftLogPath = "/var/log/netfilter/nft.log"
	c.NetWatch.ConntrackPath = ""
	c.NetWatch.PollSeconds = 10
	c.NetWatch.WindowSeconds = 300
	c.NetWatch.MinPorts = 20
	c.NetWatch.MinConns = 30
	c.NetWatch.Proto = "tcp"
	c.NetWatch.CooldownMinutes = 30
	c.NetWatch.RDNS = false
	c.NetWatch.ReadGzip = false
	// AI 规则工厂默认关闭；协议默认 OpenAI Chat Completions，Base URL 留空时
	// 由协议补厂商默认（OpenAI 为 https://api.openai.com/v1，星火为
	// https://maas-api.cn-huabei-1.xf-yun.com/v2）。模型名需按账号实际开通的版本填。
	// key 不在配置里，见 AIKeySource()。
	c.AI.Enabled = false
	c.AI.Protocol = AIProtocolOpenAI
	c.AI.BaseURL = ""
	c.AI.Endpoint = ""
	c.AI.Model = ""
	c.AI.KeyFile = "/etc/secops/ai.key"
	c.AI.KeyEnv = "SECOPS_AI_KEY"
	c.AI.TimeoutSeconds = 30
	// 推理模型（如 spark-x2.6）的 reasoning_content 会占用输出额度，1024 太小
	// 容易在正文 JSON 输出中途截断（finish_reason=length），导致 datepattern
	// 等字段残缺而校验失败。4096 足以覆盖推理 + 完整 JSON 正文。
	c.AI.MaxTokens = 4096
	c.AI.ShadowMinutes = 30
	c.Report.Enabled = true
	c.Report.KeepDays = 90
	return c
}

// AI 上游协议。前四个是管理台可选的"真实协议"，后两个是历史值：
// spark / custom 仍然按 OpenAI Chat Completions 兼容格式发送，保证旧配置不改也能用。
const (
	AIProtocolOpenAI    = "openai"           // OpenAI Chat Completions
	AIProtocolResponses = "openai-responses" // OpenAI Responses（/responses + input/output）
	AIProtocolAnthropic = "anthropic"        // Anthropic Messages（x-api-key + anthropic-version）
	AIProtocolGemini    = "gemini"           // Gemini 原生 generateContent（contents + systemInstruction）
	AIProtocolSpark     = "spark"            // 历史值：讯飞星火 MaaS，OpenAI 兼容
	AIProtocolCustom    = "custom"           // 历史值：其他 OpenAI 兼容服务
)

// AIProtocolBase 返回协议对应的厂商默认 Base URL（custom 没有默认，需自填）。
func AIProtocolBase(protocol string) string {
	switch protocol {
	case AIProtocolOpenAI, AIProtocolResponses:
		return "https://api.openai.com/v1"
	case AIProtocolAnthropic:
		return "https://api.anthropic.com/v1"
	case AIProtocolGemini:
		return "https://generativelanguage.googleapis.com/v1beta"
	case AIProtocolSpark:
		return "https://maas-api.cn-huabei-1.xf-yun.com/v2"
	}
	return ""
}

// AIProtocolChatFamily 判断协议是否走 OpenAI Chat Completions 兼容格式。
// 历史协议 spark / custom 都属于这一族，请求路径与分析方式完全一致。
func AIProtocolChatFamily(protocol string) bool {
	switch protocol {
	case AIProtocolOpenAI, AIProtocolSpark, AIProtocolCustom, "":
		return true
	}
	return false
}

// AIProtocolVersion 返回 Anthropic 需要的 anthropic-version 头。
const AIProtocolAnthropicVersion = "2023-06-01"

// NormalizeAIProtocol 归一化协议名；留空按 OpenAI Chat Completions 处理。
func NormalizeAIProtocol(protocol string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(protocol))
	if p == "" {
		return AIProtocolOpenAI, nil
	}
	switch p {
	case AIProtocolOpenAI, AIProtocolResponses, AIProtocolAnthropic, AIProtocolGemini,
		AIProtocolSpark, AIProtocolCustom:
		return p, nil
	}
	return "", fmt.Errorf("ai.protocol 必须是 openai|openai-responses|anthropic|gemini（兼容 spark|custom）: %q", protocol)
}

// AIProtocolEndpoint 按协议把 Base URL 拼成真实调用地址。
//
// 各协议的"Base URL 填到哪一层"不一样，这里就是唯一口径：
//   - openai / spark / custom：Base + /chat/completions（已是完整地址则原样保留）
//   - openai-responses：Base + /responses
//   - anthropic：Base + /messages
//   - gemini：Base + /models/{model}:generateContent（model 为空时只回 Base）
func AIProtocolEndpoint(protocol, base, model string) string {
	b := strings.TrimRight(strings.TrimSpace(base), "/")
	if b == "" {
		return ""
	}
	lower := strings.ToLower(b)
	switch {
	case AIProtocolChatFamily(protocol):
		if strings.HasSuffix(lower, "/chat/completions") {
			return b
		}
		return b + "/chat/completions"
	case protocol == AIProtocolResponses:
		if strings.HasSuffix(lower, "/responses") {
			return b
		}
		return b + "/responses"
	case protocol == AIProtocolAnthropic:
		if strings.HasSuffix(lower, "/messages") {
			return b
		}
		return b + "/messages"
	case protocol == AIProtocolGemini:
		if strings.Contains(lower, ":generatecontent") {
			return b
		}
		m := strings.TrimSpace(model)
		m = strings.TrimPrefix(m, "models/")
		if m == "" {
			return b
		}
		return b + "/models/" + m + ":generateContent"
	}
	return b
}

// AIEndpointFromBase 是 Chat Completions 的历史简写，保留给旧调用点。
func AIEndpointFromBase(base string) string {
	return AIProtocolEndpoint(AIProtocolOpenAI, base, "")
}

// AIBaseFromEndpoint 从完整地址反推 Base URL（兼容只配了 ai.endpoint 的旧配置）。
func AIBaseFromEndpoint(endpoint string) string {
	e := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if strings.HasSuffix(strings.ToLower(e), "/chat/completions") {
		return e[:len(e)-len("/chat/completions")]
	}
	return e
}

// DetectAIProtocol 按主机名猜测协议，供旧配置与管理台回显使用。
func DetectAIProtocol(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return AIProtocolCustom
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case host == "api.openai.com" || strings.HasSuffix(host, ".openai.com"):
		return AIProtocolOpenAI
	case strings.HasSuffix(host, ".xf-yun.com"):
		return AIProtocolSpark
	}
	return AIProtocolCustom
}

// ValidateAIModel 校验单个模型名：非空、有长度上限、不含空白/控制字符。
func ValidateAIModel(model string) error {
	m := strings.TrimSpace(model)
	if m == "" {
		return fmt.Errorf("模型名不能为空")
	}
	if len(m) > 128 {
		return fmt.Errorf("模型名过长（>128）")
	}
	if strings.ContainsAny(m, " \t\r\n\x00") {
		return fmt.Errorf("模型名不能包含空白或换行: %q", m)
	}
	return nil
}

func checkAIScheme(u *url.URL, raw string) error {
	if u.User != nil {
		return fmt.Errorf("AI 地址不允许携带用户名/密码")
	}
	switch u.Scheme {
	case "https":
	case "http":
		// 仅允许回环 http（本地桩服务）；把日志发到明文公网等于泄露。
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("AI 地址的 http 只允许回环地址（本地桩服务），当前 %q；生产必须 https", raw)
		}
	default:
		return fmt.Errorf("AI 地址必须是 https（或回环 http）: %q", raw)
	}
	return nil
}

// ValidateAIBaseURL 校验 Base URL：http(s)、有主机名、不带凭据/查询串/片段。
func ValidateAIBaseURL(base string) error {
	if base == "" {
		return nil
	}
	if len(base) > 2048 {
		return fmt.Errorf("ai.base_url 过长（>2048）")
	}
	if strings.ContainsAny(base, "\r\n\x00") {
		return fmt.Errorf("ai.base_url 含换行或空字节")
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return fmt.Errorf("ai.base_url 不是合法 URL: %q", base)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("ai.base_url 不能带查询串或片段: %q", base)
	}
	return checkAIScheme(u, base)
}

// ValidateAIEndpoint 校验完整 Chat Completions 地址。
func ValidateAIEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return fmt.Errorf("ai.endpoint 不是合法 URL: %q", endpoint)
	}
	return checkAIScheme(u, endpoint)
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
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
	// 不在此处校验：AI 的 enabled/model 关系依赖运行时设置（界面配置的模型），
	// 必须由调用方在合并运行时设置后再校验（见 loadBase / web）。
	return c, nil
}

// ValidateAI 校验 AI 规则工厂在启用状态下的完整性。
// 必须在合并运行时设置（界面写入的模型/endpoint）之后调用，
// 否则会因基线 config.json 里 enabled=true 而模型尚未合并而误报。
func (c *Config) ValidateAI() error {
	if !c.AI.Enabled {
		return nil
	}
	if c.AI.Model == "" {
		return fmt.Errorf("ai.enabled=true 时必须配置 ai.model 或 ai.models")
	}
	if err := ValidateAIEndpoint(c.AI.Endpoint); err != nil {
		return err
	}
	if c.AI.DailyAt != "" {
		if _, err := scansched.Parse(c.AI.DailyAt); err != nil {
			return fmt.Errorf("ai.daily_at 格式非法（应为 HH:MM 或 DOW HH:MM）: %q", c.AI.DailyAt)
		}
	}
	for _, src := range c.AI.LogSources {
		if src.LogPath == "" {
			return fmt.Errorf("ai.log_sources 中 %q 缺少 log_path", src.Name)
		}
	}
	return nil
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
	switch strings.ToLower(strings.TrimSpace(c.AV.ScanYara)) {
	case "", "auto":
		c.AV.ScanYara = "auto"
	case "on", "off":
		c.AV.ScanYara = strings.ToLower(strings.TrimSpace(c.AV.ScanYara))
	default:
		return fmt.Errorf("av.scan_yara 必须是 auto|on|off: %q", c.AV.ScanYara)
	}
	for _, d := range append(append([]string{}, c.AV.YaraRulesDirs...), c.AV.RealtimeDirs...) {
		if d = strings.TrimSpace(d); d != "" && !path.IsAbs(d) {
			return fmt.Errorf("av 的规则/监控目录必须是绝对路径: %q", d)
		}
	}
	for _, d := range c.AV.RealtimeExclude {
		if d = strings.TrimSpace(d); d != "" && !path.IsAbs(d) {
			return fmt.Errorf("av.realtime_exclude 必须是绝对路径: %q", d)
		}
	}
	if c.AV.RealtimeDebounceMS != 0 && (c.AV.RealtimeDebounceMS < 200 || c.AV.RealtimeDebounceMS > 60000) {
		return fmt.Errorf("av.realtime_debounce_ms 必须在 200..60000")
	}
	if c.AV.RealtimeMaxQueue != 0 && (c.AV.RealtimeMaxQueue < 16 || c.AV.RealtimeMaxQueue > 65536) {
		return fmt.Errorf("av.realtime_max_queue 必须在 16..65536")
	}
	// ---- scanwatch：只读 access log 的可疑扫描识别 ----
	//
	// 零值一律补默认：老配置文件里没有 scanwatch 段时，也要能安全地补齐，
	// 而不是把 poll=0 当成"每 0 秒轮询一次"。
	if len(c.ScanWatch.Logs) == 0 {
		c.ScanWatch.Logs = []string{"/var/log/nginx/access.secops.log"}
	}
	if len(c.ScanWatch.Logs) > 8 {
		return fmt.Errorf("scanwatch.logs 最多 8 个日志源（当前 %d）", len(c.ScanWatch.Logs))
	}
	seenLog := map[string]bool{}
	cleanedLogs := make([]string, 0, len(c.ScanWatch.Logs))
	for i, l := range c.ScanWatch.Logs {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if strings.ContainsAny(l, "\r\n\x00") {
			return fmt.Errorf("scanwatch.logs[%d] 含换行或空字节", i)
		}
		if !path.IsAbs(l) {
			return fmt.Errorf("scanwatch.logs[%d] 必须是绝对路径: %q", i, l)
		}
		l = path.Clean(l)
		if !seenLog[l] {
			seenLog[l] = true
			cleanedLogs = append(cleanedLogs, l)
		}
	}
	if len(cleanedLogs) == 0 {
		return fmt.Errorf("scanwatch.logs 至少需要一个绝对路径")
	}
	c.ScanWatch.Logs = cleanedLogs
	c.ScanWatch.LogFormat = strings.ToLower(strings.TrimSpace(c.ScanWatch.LogFormat))
	switch c.ScanWatch.LogFormat {
	case "":
		c.ScanWatch.LogFormat = "secops"
	case "secops", "combined":
	default:
		return fmt.Errorf("scanwatch.log_format 必须是 secops|combined: %q", c.ScanWatch.LogFormat)
	}
	if c.ScanWatch.PollSeconds == 0 {
		c.ScanWatch.PollSeconds = 10
	}
	if c.ScanWatch.PollSeconds < 1 || c.ScanWatch.PollSeconds > 120 {
		return fmt.Errorf("scanwatch.poll_seconds 必须在 1..120")
	}
	if c.ScanWatch.WindowSeconds == 0 {
		c.ScanWatch.WindowSeconds = 300
	}
	if c.ScanWatch.WindowSeconds < 30 || c.ScanWatch.WindowSeconds > 3600 {
		return fmt.Errorf("scanwatch.window_seconds 必须在 30..3600")
	}
	if c.ScanWatch.MinRequests == 0 {
		c.ScanWatch.MinRequests = 30
	}
	if c.ScanWatch.MinRequests < 3 || c.ScanWatch.MinRequests > 100000 {
		return fmt.Errorf("scanwatch.min_requests 必须在 3..100000")
	}
	if c.ScanWatch.ErrorRatio == 0 {
		c.ScanWatch.ErrorRatio = 0.8
	}
	if c.ScanWatch.ErrorRatio <= 0.05 || c.ScanWatch.ErrorRatio > 1 {
		return fmt.Errorf("scanwatch.error_ratio 必须在 (0.05, 1]")
	}
	if c.ScanWatch.RhythmCV == 0 {
		c.ScanWatch.RhythmCV = 0.25
	}
	if c.ScanWatch.RhythmCV <= 0 || c.ScanWatch.RhythmCV > 1 {
		return fmt.Errorf("scanwatch.rhythm_cv 必须在 (0, 1]")
	}
	if c.ScanWatch.CooldownMinutes == 0 {
		c.ScanWatch.CooldownMinutes = 30
	}
	if c.ScanWatch.CooldownMinutes < 1 || c.ScanWatch.CooldownMinutes > 1440 {
		return fmt.Errorf("scanwatch.cooldown_minutes 必须在 1..1440")
	}
	// netwatch 校验：与 scanwatch 对称，只校验阈值与数据源合法性。
	c.NetWatch.Source = strings.ToLower(strings.TrimSpace(c.NetWatch.Source))
	switch c.NetWatch.Source {
	case "", "conntrack":
		c.NetWatch.Source = "conntrack"
	case "nft-log":
	default:
		return fmt.Errorf("netwatch.source 必须是 conntrack|nft-log: %q", c.NetWatch.Source)
	}
	if c.NetWatch.Source == "nft-log" && strings.TrimSpace(c.NetWatch.NftLogPath) == "" {
		return fmt.Errorf("netwatch.nft_log_path 不能为空（source=nft-log 时必须指定日志文件）")
	}
	if c.NetWatch.PollSeconds == 0 {
		c.NetWatch.PollSeconds = 10
	}
	if c.NetWatch.PollSeconds < 1 || c.NetWatch.PollSeconds > 120 {
		return fmt.Errorf("netwatch.poll_seconds 必须在 1..120")
	}
	if c.NetWatch.WindowSeconds == 0 {
		c.NetWatch.WindowSeconds = 300
	}
	if c.NetWatch.WindowSeconds < 30 || c.NetWatch.WindowSeconds > 3600 {
		return fmt.Errorf("netwatch.window_seconds 必须在 30..3600")
	}
	if c.NetWatch.MinPorts == 0 {
		c.NetWatch.MinPorts = 20
	}
	if c.NetWatch.MinPorts < 3 || c.NetWatch.MinPorts > 65535 {
		return fmt.Errorf("netwatch.min_ports 必须在 3..65535")
	}
	if c.NetWatch.MinConns == 0 {
		c.NetWatch.MinConns = 30
	}
	if c.NetWatch.MinConns < 3 || c.NetWatch.MinConns > 1000000 {
		return fmt.Errorf("netwatch.min_conns 必须在 3..1000000")
	}
	c.NetWatch.Proto = strings.ToLower(strings.TrimSpace(c.NetWatch.Proto))
	if c.NetWatch.Proto == "" {
		c.NetWatch.Proto = "tcp"
	}
	switch c.NetWatch.Proto {
	case "tcp", "udp", "icmp":
	default:
		return fmt.Errorf("netwatch.proto 必须是 tcp|udp|icmp: %q", c.NetWatch.Proto)
	}
	if c.NetWatch.CooldownMinutes == 0 {
		c.NetWatch.CooldownMinutes = 30
	}
	if c.NetWatch.CooldownMinutes < 1 || c.NetWatch.CooldownMinutes > 1440 {
		return fmt.Errorf("netwatch.cooldown_minutes 必须在 1..1440")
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
	if c.Geo.Granularity == "" {
		c.Geo.Granularity = "country"
	}
	switch c.Geo.Granularity {
	case "country", "province", "city":
	default:
		return fmt.Errorf("geo.granularity 必须是 country|province|city: %q", c.Geo.Granularity)
	}
	for _, n := range c.Geo.ASNs {
		if n <= 0 || n > 4294967295 {
			return fmt.Errorf("geo.asns 里的 ASN 越界（1..4294967295）: %d", n)
		}
	}
	if len(c.Geo.ASNs) > 50 {
		return fmt.Errorf("geo.asns 最多 50 个（当前 %d）", len(c.Geo.ASNs))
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
		c.AI.MaxTokens = 4096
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
	// ---- 协议 / Base URL / 模型列表归一化 ----
	//
	// 兼容三种历史写法：只写 protocol、只写 base_url、只写完整 endpoint。
	// 推导方向固定为 protocol → base_url → endpoint，避免三份配置互相打架。
	if strings.TrimSpace(c.AI.Protocol) == "" {
		switch {
		case c.AI.BaseURL != "":
			c.AI.Protocol = DetectAIProtocol(c.AI.BaseURL)
		case c.AI.Endpoint != "":
			c.AI.Protocol = DetectAIProtocol(c.AI.Endpoint)
		default:
			c.AI.Protocol = AIProtocolOpenAI
		}
	}
	proto, err := NormalizeAIProtocol(c.AI.Protocol)
	if err != nil {
		return err
	}
	c.AI.Protocol = proto
	// 旧配置只有 endpoint 时反推 base_url；但只对 Chat 兼容族成立——
	// Responses/Anthropic/Gemini 的 endpoint 是推导结果，拿它反推 base_url 会把
	// 切换协议前遗留的旧地址当成用户配置。非 Chat 族一律直接用协议默认/显式 base_url。
	if c.AI.BaseURL == "" && c.AI.Endpoint != "" && AIProtocolChatFamily(c.AI.Protocol) {
		c.AI.BaseURL = AIBaseFromEndpoint(c.AI.Endpoint)
	}
	if c.AI.BaseURL == "" {
		c.AI.BaseURL = AIProtocolBase(c.AI.Protocol)
	}
	c.AI.BaseURL = strings.TrimRight(strings.TrimSpace(c.AI.BaseURL), "/")
	if err := ValidateAIBaseURL(c.AI.BaseURL); err != nil {
		return err
	}
	c.AI.Endpoint = strings.TrimSpace(c.AI.Endpoint)
	for i := range c.AI.Models {
		c.AI.Models[i] = strings.TrimSpace(c.AI.Models[i])
		if err := ValidateAIModel(c.AI.Models[i]); err != nil {
			return fmt.Errorf("ai.models[%d]: %w", i, err)
		}
	}
	if c.AI.Model == "" && len(c.AI.Models) > 0 {
		c.AI.Model = c.AI.Models[0]
	}
	if c.AI.Model != "" {
		if err := ValidateAIModel(c.AI.Model); err != nil {
			return fmt.Errorf("ai.model: %w", err)
		}
		if !containsString(c.AI.Models, c.AI.Model) {
			c.AI.Models = append(c.AI.Models, c.AI.Model)
		}
	}
	// endpoint 必须在模型确定之后再推导：Gemini 的路径里带模型名。
	// Chat 兼容族允许显式 endpoint（保留自定义路径）；其余协议一律按 base_url + 模型重算，
	// 避免切换协议后还沿用上一种协议的旧路径。
	if !AIProtocolChatFamily(c.AI.Protocol) || c.AI.Endpoint == "" {
		c.AI.Endpoint = AIProtocolEndpoint(c.AI.Protocol, c.AI.BaseURL, c.AI.Model)
	}
	// endpoint 的 scheme 校验（明文 http 只允许回环）是安全不变量，与 enabled/model
	// 无关，必须在此处立即执行，不能推迟到 ValidateAI——否则只调 Validate() 的调用方
	// 会放过把日志发往明文公网的 endpoint。
	if err := ValidateAIEndpoint(c.AI.Endpoint); err != nil {
		return err
	}
	// AI 启用但没有任何模型：宁可拒绝启动，也不要带着无模型配置跑起来。
	// 运行时设置已在 ApplyRuntimeSettings 阶段合并，此处检查不会误判基线配置。
	if c.AI.Enabled && c.AI.Model == "" && len(c.AI.Models) == 0 {
		return fmt.Errorf("ai.enabled=true 时必须配置 ai.model 或 ai.models")
	}
	// AI 的 enabled/model 存在性单独放在 ValidateAI，由调用方
	// 在合并运行时设置（界面配置的模型）之后执行，避免基线配置里 enabled=true
	// 而模型来自运行时设置时被误判为缺失。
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

// AIKey 解析模型 key，只返回 key 本身（来源见 AIKeySource）。
func (c *Config) AIKey() (string, error) {
	k, _, err := c.AIKeySource()
	return k, err
}

// AIKeySource 解析模型 key 并返回来源（web|env|file）。
//
// 优先级：管理台保存的 key（数据目录 runtime-settings.json，0600）> 环境变量 >
// 仓库外文件。管理台保存是最新的一次显式操作，不应被更早部署的环境变量悄悄盖掉。
//
// 任何"把 key 写进 config.json"的路径都不存在；缺失时返回可操作的中文错误，
// 而不是拿空 key 去请求、让上游回一个含糊的 401。
func (c *Config) AIKeySource() (string, string, error) {
	if strings.TrimSpace(c.AI.KeyRuntime) != "" {
		k, err := cleanKey(c.AI.KeyRuntime, "管理台保存的 key")
		return k, "web", err
	}
	if c.AI.KeyEnv != "" {
		if v := strings.TrimSpace(os.Getenv(c.AI.KeyEnv)); v != "" {
			k, err := cleanKey(v, "环境变量 "+c.AI.KeyEnv)
			return k, "env", err
		}
	}
	if c.AI.KeyFile == "" {
		return "", "", fmt.Errorf("缺少模型 key：请在管理台填入上游 API Key，或设置环境变量 %s，或配置 ai.key_file（仓库外、0600）", c.AI.KeyEnv)
	}
	st, err := os.Stat(c.AI.KeyFile)
	if err != nil {
		if os.IsNotExist(err) {
			return "", "", fmt.Errorf("缺少模型 key：环境变量 %s 未设置，且 key 文件 %s 不存在", c.AI.KeyEnv, c.AI.KeyFile)
		}
		return "", "", fmt.Errorf("读取 key 文件 %s 失败: %w", c.AI.KeyFile, err)
	}
	if st.IsDir() {
		return "", "", fmt.Errorf("ai.key_file 指向目录: %s", c.AI.KeyFile)
	}
	// Windows 的权限位语义不同，只在类 Unix 上做强校验。
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", "", fmt.Errorf("key 文件 %s 权限过宽（%o），应为 0600（chmod 600 %s）", c.AI.KeyFile, st.Mode().Perm(), c.AI.KeyFile)
	}
	b, err := os.ReadFile(c.AI.KeyFile)
	if err != nil {
		return "", "", fmt.Errorf("读取 key 文件 %s 失败: %w", c.AI.KeyFile, err)
	}
	k, err := cleanKey(string(b), "文件 "+c.AI.KeyFile)
	return k, "file", err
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
