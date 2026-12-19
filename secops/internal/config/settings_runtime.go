package config

// 管理台可改的运行期设置（扫描计划 / 告警通道 / GeoIP 开关）。
//
// 与 intel-feeds.json、maxmind.json 同一条原则：config.json 是 root:secops 0640 的
// 基线文件，守护进程只有读权限；程序绝不回写它。经常改、且可能含凭据（SMTP 密码）
// 的设置单独放一个 0600 文件，优先级高于 config.json，删掉即回基线。
//
// 字段用指针区分"没改"和"显式改成零值"：Web 表单只提交用户动过的项，
// 未提交的项保持 config.json 里的值，避免一次保存把没显示的字段清空。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// ScanSettings 是扫描计划的覆盖项。
type ScanSettings struct {
	ScanRoots          *[]string `json:"scan_roots,omitempty"`
	ExcludeDirs        *[]string `json:"exclude_dirs,omitempty"`
	FullScanEnabled    *bool     `json:"full_scan_enabled,omitempty"`
	FullScanAt         *string   `json:"full_scan_at,omitempty"`
	FullScanRoots      *[]string `json:"full_scan_roots,omitempty"`
	IncrementalEnabled *bool     `json:"incremental_enabled,omitempty"`
	IncrementalMinutes *int      `json:"incremental_minutes,omitempty"`
	IncrementalRoots   *[]string `json:"incremental_roots,omitempty"`
}

// AlertSettings 是告警渠道（webhook / SMTP）的覆盖项。
type AlertSettings struct {
	Channels     *[]string `json:"channels,omitempty"`
	SMTPHost     *string   `json:"smtp_host,omitempty"`
	SMTPPort     *int      `json:"smtp_port,omitempty"`
	SMTPUser     *string   `json:"smtp_user,omitempty"`
	SMTPPassword *string   `json:"smtp_password,omitempty"`
	From         *string   `json:"from,omitempty"`
	To           *[]string `json:"to,omitempty"`
	Webhook      *string   `json:"webhook,omitempty"`
	// WebhookFormat 决定请求体结构：generic|wecom|dingtalk|feishu|slack。
	WebhookFormat  *string `json:"webhook_format,omitempty"`
	WebhookKeyword *string `json:"webhook_keyword,omitempty"`
	// WebhookSecret 是钉钉加签密钥，与 SMTP 密码同级：只落 0600 文件，不回显明文。
	WebhookSecret *string `json:"webhook_secret,omitempty"`
}

// GeoSettings 是 GeoIP 的总开关、数据源与"按国家生成集合"的覆盖项。
//
// Mode/Granularity/Countries 是管理台 Geo 卡片里可编辑的那几项：
// 它们只决定"按哪个口径从库生成 state.geo 集合"，不直接改防火墙规则。
type GeoSettings struct {
	Enabled     *bool     `json:"enabled,omitempty"`
	Source      *string   `json:"source,omitempty"`
	Mode        *string   `json:"mode,omitempty"`
	Granularity *string   `json:"granularity,omitempty"`
	Countries   *[]string `json:"countries,omitempty"`
	Provinces   *[]string `json:"provinces,omitempty"`
	Cities      *[]string `json:"cities,omitempty"`
	ASNs        *[]int    `json:"asns,omitempty"`
}

// AISettings 是 AI 模型接入的覆盖项（协议 / Base URL / key / 模型列表）。
//
// key 与 SMTP 密码同级：只落数据目录的 0600 文件，绝不回写 config.json、
// 绝不回显完整明文。删除该文件的 ai 段即回到 config.json 基线。
type AISettings struct {
	Protocol     *string   `json:"protocol,omitempty"`
	BaseURL      *string   `json:"base_url,omitempty"`
	Key          *string   `json:"key,omitempty"`
	Models       *[]string `json:"models,omitempty"`
	DefaultModel *string   `json:"default_model,omitempty"`
}

// ScanWatchSettings 是可疑扫描识别（scanwatch）的覆盖项。
//
// 与扫描计划同一层：改的是"下一轮轮询用什么参数"，不碰策略、不进 60 秒确认窗口。
type ScanWatchSettings struct {
	Enabled         *bool     `json:"enabled,omitempty"`
	Logs            *[]string `json:"logs,omitempty"`
	LogFormat       *string   `json:"log_format,omitempty"`
	PollSeconds     *int      `json:"poll_seconds,omitempty"`
	WindowSeconds   *int      `json:"window_seconds,omitempty"`
	MinRequests     *int      `json:"min_requests,omitempty"`
	ErrorRatio      *float64  `json:"error_ratio,omitempty"`
	RhythmCV        *float64  `json:"rhythm_cv,omitempty"`
	CooldownMinutes *int      `json:"cooldown_minutes,omitempty"`
	RDNS            *bool     `json:"rdns,omitempty"`
	ReadGzip        *bool     `json:"read_gzip,omitempty"`
}

// NetWatchSettings 是网络层端口扫描识别（netwatch）的覆盖项。
//
// 与 scanwatch 同一层：改的是"下一轮轮询用什么参数"，不碰策略、不进 60 秒确认窗口。
type NetWatchSettings struct {
	Enabled          *bool   `json:"enabled,omitempty"`
	Source           *string `json:"source,omitempty"`
	NftLogPath       *string `json:"nft_log_path,omitempty"`
	ConntrackPath    *string `json:"conntrack_path,omitempty"`
	PollSeconds      *int    `json:"poll_seconds,omitempty"`
	WindowSeconds    *int    `json:"window_seconds,omitempty"`
	MinPorts         *int    `json:"min_ports,omitempty"`
	MinConns         *int    `json:"min_conns,omitempty"`
	Proto            *string `json:"proto,omitempty"`
	CooldownMinutes  *int    `json:"cooldown_minutes,omitempty"`
	RDNS             *bool   `json:"rdns,omitempty"`
	ReadGzip         *bool   `json:"read_gzip,omitempty"`
}

// RealtimeSettings 是文件实时监控（inotify）的覆盖项。
//
// 与扫描计划同一层：只改"secopsd 用哪个开关、监控哪些目录"，
// 由 av.WatchRealtime 的 supervisor 轮询后热启停 inotifywait，不需要重启服务。
type RealtimeSettings struct {
	Enabled *bool     `json:"enabled,omitempty"`
	Dirs    *[]string `json:"dirs,omitempty"`
}

// RuntimeSettings 是 runtime-settings.json 的内容。
type RuntimeSettings struct {
	Version   int               `json:"version"`
	Scan      ScanSettings      `json:"scan"`
	Alert     AlertSettings     `json:"alert"`
	Geo       GeoSettings       `json:"geo"`
	AI        AISettings        `json:"ai"`
	ScanWatch ScanWatchSettings `json:"scanwatch"`
	NetWatch  NetWatchSettings  `json:"netwatch"`
	Realtime  RealtimeSettings  `json:"realtime"`
}

// RuntimeSettingsPath 返回运行期设置文件路径（放在数据目录，0600）。
func RuntimeSettingsPath(stateDir string) string {
	return filepath.Join(stateDir, "runtime-settings.json")
}

// LoadRuntimeSettings 读设置文件；不存在时返回空覆盖集合。
func LoadRuntimeSettings(stateDir string) (*RuntimeSettings, error) {
	r := &RuntimeSettings{Version: 1}
	b, err := os.ReadFile(RuntimeSettingsPath(stateDir))
	if err != nil {
		if os.IsNotExist(err) {
			return r, nil
		}
		return nil, err
	}
	if len(b) > 128<<10 {
		return nil, fmt.Errorf("%s 异常过大（%d 字节），拒绝加载", RuntimeSettingsPath(stateDir), len(b))
	}
	if err := json.Unmarshal(b, r); err != nil {
		return nil, fmt.Errorf("解析 %s 失败: %w", RuntimeSettingsPath(stateDir), err)
	}
	if r.Version == 0 {
		r.Version = 1
	}
	return r, nil
}

// Save 原子写入（临时文件 + rename），权限固定 0600。
// 文件可能包含 SMTP 密码，因此不给组读权限，也不走 0640。
func (r *RuntimeSettings) Save(stateDir string) error {
	r.Version = 1
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return err
	}
	dst := RuntimeSettingsPath(stateDir)
	tmp := dst + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// ApplyRuntimeSettings 把覆盖值合进配置。必须在 Rebase 之后调用。
func (c *Config) ApplyRuntimeSettings(stateDir string) error {
	r, err := LoadRuntimeSettings(stateDir)
	if err != nil {
		return err
	}
	sc := r.Scan
	if sc.ScanRoots != nil {
		c.AV.ScanRoots = append([]string(nil), (*sc.ScanRoots)...)
	}
	if sc.ExcludeDirs != nil {
		c.AV.ExcludeDirs = append([]string(nil), (*sc.ExcludeDirs)...)
	}
	if sc.FullScanEnabled != nil {
		c.AV.FullScanEnabled = *sc.FullScanEnabled
	}
	if sc.FullScanAt != nil {
		c.AV.FullScanAt = *sc.FullScanAt
	}
	if sc.FullScanRoots != nil {
		c.AV.FullScanRoots = append([]string(nil), (*sc.FullScanRoots)...)
	}
	if sc.IncrementalEnabled != nil {
		c.AV.IncrementalEnabled = *sc.IncrementalEnabled
	}
	if sc.IncrementalMinutes != nil {
		c.AV.IncrementalMinutes = *sc.IncrementalMinutes
	}
	if sc.IncrementalRoots != nil {
		c.AV.IncrementalRoots = append([]string(nil), (*sc.IncrementalRoots)...)
	}

	al := r.Alert
	if al.Channels != nil {
		c.AV.AlertChannels = append([]string(nil), (*al.Channels)...)
	}
	if al.SMTPHost != nil {
		c.Notify.SMTPHost = *al.SMTPHost
	}
	if al.SMTPPort != nil {
		c.Notify.SMTPPort = *al.SMTPPort
	}
	if al.SMTPUser != nil {
		c.Notify.SMTPUser = *al.SMTPUser
	}
	if al.SMTPPassword != nil {
		c.Notify.SMTPPassword = *al.SMTPPassword
	}
	if al.From != nil {
		c.Notify.From = *al.From
	}
	if al.To != nil {
		c.Notify.To = append([]string(nil), (*al.To)...)
	}
	if al.Webhook != nil {
		c.Notify.Webhook = *al.Webhook
	}
	if al.WebhookFormat != nil {
		c.Notify.WebhookFormat = *al.WebhookFormat
	}
	if al.WebhookKeyword != nil {
		c.Notify.WebhookKeyword = *al.WebhookKeyword
	}
	if al.WebhookSecret != nil {
		c.Notify.WebhookSecret = *al.WebhookSecret
	}

	if r.Geo.Enabled != nil {
		v := *r.Geo.Enabled
		c.Geo.Enabled = &v
	}
	if r.Geo.Source != nil {
		c.Geo.Source = *r.Geo.Source
	}
	if r.Geo.Mode != nil {
		c.Geo.Mode = *r.Geo.Mode
	}
	if r.Geo.Granularity != nil {
		c.Geo.Granularity = *r.Geo.Granularity
	}
	if r.Geo.Countries != nil {
		c.Geo.Countries = append([]string(nil), (*r.Geo.Countries)...)
	}
	if r.Geo.Provinces != nil {
		c.Geo.Provinces = append([]string(nil), (*r.Geo.Provinces)...)
	}
	if r.Geo.Cities != nil {
		c.Geo.Cities = append([]string(nil), (*r.Geo.Cities)...)
	}
	if r.Geo.ASNs != nil {
		c.Geo.ASNs = append([]int(nil), (*r.Geo.ASNs)...)
	}

	// AI：先覆盖协议/Base URL，再覆盖模型列表，最后覆盖默认模型。
	// base_url 变化时清空 endpoint，交给 Validate 按 base_url 重新派生，
	// 避免旧 endpoint 把新 base_url 顶掉。
	ai := r.AI
	if ai.Protocol != nil {
		c.AI.Protocol = *ai.Protocol
	}
	if ai.BaseURL != nil {
		c.AI.BaseURL = *ai.BaseURL
		c.AI.Endpoint = ""
	}
	if ai.Models != nil {
		c.AI.Models = append([]string(nil), (*ai.Models)...)
		c.AI.Model = ""
		if len(c.AI.Models) > 0 {
			c.AI.Model = c.AI.Models[0]
		}
	}
	if ai.DefaultModel != nil {
		c.AI.Model = *ai.DefaultModel
	}
	if ai.Key != nil {
		c.AI.KeyRuntime = *ai.Key
	}

	sw := r.ScanWatch
	if sw.Enabled != nil {
		c.ScanWatch.Enabled = *sw.Enabled
	}
	if sw.Logs != nil {
		c.ScanWatch.Logs = append([]string(nil), (*sw.Logs)...)
	}
	if sw.LogFormat != nil {
		c.ScanWatch.LogFormat = *sw.LogFormat
	}
	if sw.PollSeconds != nil {
		c.ScanWatch.PollSeconds = *sw.PollSeconds
	}
	if sw.WindowSeconds != nil {
		c.ScanWatch.WindowSeconds = *sw.WindowSeconds
	}
	if sw.MinRequests != nil {
		c.ScanWatch.MinRequests = *sw.MinRequests
	}
	if sw.ErrorRatio != nil {
		c.ScanWatch.ErrorRatio = *sw.ErrorRatio
	}
	if sw.RhythmCV != nil {
		c.ScanWatch.RhythmCV = *sw.RhythmCV
	}
	if sw.CooldownMinutes != nil {
		c.ScanWatch.CooldownMinutes = *sw.CooldownMinutes
	}
	if sw.RDNS != nil {
		c.ScanWatch.RDNS = *sw.RDNS
	}
	if sw.ReadGzip != nil {
		c.ScanWatch.ReadGzip = *sw.ReadGzip
	}

	nw := r.NetWatch
	if nw.Enabled != nil {
		c.NetWatch.Enabled = *nw.Enabled
	}
	if nw.Source != nil {
		c.NetWatch.Source = *nw.Source
	}
	if nw.NftLogPath != nil {
		c.NetWatch.NftLogPath = *nw.NftLogPath
	}
	if nw.ConntrackPath != nil {
		c.NetWatch.ConntrackPath = *nw.ConntrackPath
	}
	if nw.PollSeconds != nil {
		c.NetWatch.PollSeconds = *nw.PollSeconds
	}
	if nw.WindowSeconds != nil {
		c.NetWatch.WindowSeconds = *nw.WindowSeconds
	}
	if nw.MinPorts != nil {
		c.NetWatch.MinPorts = *nw.MinPorts
	}
	if nw.MinConns != nil {
		c.NetWatch.MinConns = *nw.MinConns
	}
	if nw.Proto != nil {
		c.NetWatch.Proto = *nw.Proto
	}
	if nw.CooldownMinutes != nil {
		c.NetWatch.CooldownMinutes = *nw.CooldownMinutes
	}
	if nw.RDNS != nil {
		c.NetWatch.RDNS = *nw.RDNS
	}
	if nw.ReadGzip != nil {
		c.NetWatch.ReadGzip = *nw.ReadGzip
	}

	// 实时监控：开关与目录都能热改，av.WatchRealtime 的 supervisor 轮询本结构。
	if r.Realtime.Enabled != nil {
		c.AV.RealtimeEnabled = *r.Realtime.Enabled
	}
	if r.Realtime.Dirs != nil {
		c.AV.RealtimeDirs = append([]string(nil), (*r.Realtime.Dirs)...)
	}
	return nil
}
