package api

// 管理台的配置入口：扫描计划 / 告警通道 / GeoIP 开关。
//
// 与情报源 key 同一套边界：
//   - 写接口只在 unix socket 上，且 SO_PEERCRED uid 在白名单内（server.auth）；
//   - 配置写入数据目录的 runtime-settings.json（0600），绝不回写 /etc/secops/config.json；
//   - 每次修改写审计；密钥/密码类字段只回“是否已配置”，不回明文；
//   - 改的是"下次扫描/告警用什么参数"，不碰策略、不进 60 秒确认窗口。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/av"
	"secops/internal/config"
	"secops/internal/geo"
	"secops/internal/report"
	"secops/internal/scansched"
)

// ---------- 扫描计划 ----------

type scanSettingsView struct {
	ScanRoots              []string  `json:"scan_roots"`
	ExcludeDirs            []string  `json:"exclude_dirs"`
	FullScanEnabled        bool      `json:"full_scan_enabled"`
	FullScanAt             string    `json:"full_scan_at"`
	FullScanRoots          []string  `json:"full_scan_roots"`
	FullScanRootsEffective []string  `json:"full_scan_roots_effective"`
	IncrementalEnabled     bool      `json:"incremental_enabled"`
	IncrementalMinutes     int       `json:"incremental_minutes"`
	IncrementalRoots       []string  `json:"incremental_roots"`
	IncRootsEffective      []string  `json:"incremental_roots_effective"`
	LastFull               time.Time `json:"last_full,omitempty"`
	LastIncremental        time.Time `json:"last_incremental,omitempty"`
	LastHits               int       `json:"last_hits"`
	LastError              string    `json:"last_error,omitempty"`
	RuntimePath            string    `json:"runtime_path"`
}

func firstList(lists ...[]string) []string {
	for _, l := range lists {
		if len(l) > 0 {
			return l
		}
	}
	return nil
}

func (s *Server) scanSettingsView() scanSettingsView {
	v := scanSettingsView{
		ScanRoots:              s.Cfg.AV.ScanRoots,
		ExcludeDirs:            s.Cfg.AV.ExcludeDirs,
		FullScanEnabled:        s.Cfg.AV.FullScanEnabled,
		FullScanAt:             s.Cfg.AV.FullScanAt,
		FullScanRoots:          s.Cfg.AV.FullScanRoots,
		FullScanRootsEffective: firstList(s.Cfg.AV.FullScanRoots, s.Cfg.AV.ScanRoots),
		IncrementalEnabled:     s.Cfg.AV.IncrementalEnabled,
		IncrementalMinutes:     s.Cfg.AV.IncrementalMinutes,
		IncrementalRoots:       s.Cfg.AV.IncrementalRoots,
		IncRootsEffective:      firstList(s.Cfg.AV.IncrementalRoots, s.Cfg.AV.FullScanRoots, s.Cfg.AV.ScanRoots),
		RuntimePath:            config.RuntimeSettingsPath(s.Paths.StateDir),
	}
	if st, err := av.LoadScanState(av.ScanStatePath(s.Paths.StateDir)); err == nil {
		v.LastFull = st.LastFull
		v.LastIncremental = st.LastIncremental
		v.LastHits = st.LastHits
		v.LastError = st.LastError
	}
	return v
}

type scanSettingsReq struct {
	ScanRoots          *[]string `json:"scan_roots"`
	ExcludeDirs        *[]string `json:"exclude_dirs"`
	FullScanEnabled    *bool     `json:"full_scan_enabled"`
	FullScanAt         *string   `json:"full_scan_at"`
	FullScanRoots      *[]string `json:"full_scan_roots"`
	IncrementalEnabled *bool     `json:"incremental_enabled"`
	IncrementalMinutes *int      `json:"incremental_minutes"`
	IncrementalRoots   *[]string `json:"incremental_roots"`
}

func (s *Server) handleScanSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.scanSettingsView())
	case http.MethodPost:
		s.updateScanSettings(w, r)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET/POST")
	}
}

func (s *Server) updateScanSettings(w http.ResponseWriter, r *http.Request) {
	var req scanSettingsReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 256<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}

	// 先全部校验，再落盘/改内存，避免"校验到一半已经把前几项改了"。
	var roots, excludes, fullRoots, incRoots []string
	var at string
	if req.ScanRoots != nil {
		v, err := cleanPathList(*req.ScanRoots, 64, "扫描根")
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		roots = v
	}
	if req.ExcludeDirs != nil {
		v, err := cleanPathList(*req.ExcludeDirs, 256, "排除目录")
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		excludes = v
	}
	if req.FullScanRoots != nil {
		v, err := cleanPathList(*req.FullScanRoots, 64, "全盘扫描根")
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		fullRoots = v
	}
	if req.IncrementalRoots != nil {
		v, err := cleanPathList(*req.IncrementalRoots, 64, "增量扫描根")
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		incRoots = v
	}
	if req.FullScanAt != nil {
		at = strings.TrimSpace(*req.FullScanAt)
		if _, err := scansched.Parse(at); err != nil {
			writeErr(w, http.StatusBadRequest, "全盘扫描时间无效: "+err.Error())
			return
		}
	}
	if req.IncrementalMinutes != nil {
		if *req.IncrementalMinutes < 1 || *req.IncrementalMinutes > 1440 {
			writeErr(w, http.StatusBadRequest, "增量扫描间隔必须在 1..1440 分钟")
			return
		}
	}

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	rt, err := config.LoadRuntimeSettings(s.Paths.StateDir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取运行期设置失败: "+err.Error())
		return
	}

	if req.ScanRoots != nil {
		s.Cfg.AV.ScanRoots = roots
		rt.Scan.ScanRoots = &roots
	}
	if req.ExcludeDirs != nil {
		s.Cfg.AV.ExcludeDirs = excludes
		rt.Scan.ExcludeDirs = &excludes
	}
	if req.FullScanRoots != nil {
		s.Cfg.AV.FullScanRoots = fullRoots
		rt.Scan.FullScanRoots = &fullRoots
	}
	if req.IncrementalRoots != nil {
		s.Cfg.AV.IncrementalRoots = incRoots
		rt.Scan.IncrementalRoots = &incRoots
	}
	if req.FullScanEnabled != nil {
		s.Cfg.AV.FullScanEnabled = *req.FullScanEnabled
		rt.Scan.FullScanEnabled = req.FullScanEnabled
	}
	if req.FullScanAt != nil {
		s.Cfg.AV.FullScanAt = at
		rt.Scan.FullScanAt = &at
	}
	if req.IncrementalEnabled != nil {
		s.Cfg.AV.IncrementalEnabled = *req.IncrementalEnabled
		rt.Scan.IncrementalEnabled = req.IncrementalEnabled
	}
	if req.IncrementalMinutes != nil {
		s.Cfg.AV.IncrementalMinutes = *req.IncrementalMinutes
		rt.Scan.IncrementalMinutes = req.IncrementalMinutes
	}
	if err := rt.Save(s.Paths.StateDir); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存运行期设置失败: "+err.Error())
		return
	}
	s.Log.Append(audit.Entry{
		Actor: remoteActor(r), Action: "av.plan.update", Target: "scan-schedule", Result: "ok",
		Detail: map[string]any{
			"full_enabled": s.Cfg.AV.FullScanEnabled, "full_at": s.Cfg.AV.FullScanAt,
			"full_roots":  len(s.Cfg.AV.FullScanRoots),
			"inc_enabled": s.Cfg.AV.IncrementalEnabled, "inc_minutes": s.Cfg.AV.IncrementalMinutes,
			"inc_roots":  len(s.Cfg.AV.IncrementalRoots),
			"scan_roots": len(s.Cfg.AV.ScanRoots), "excludes": len(s.Cfg.AV.ExcludeDirs),
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": s.scanSettingsView()})
}

// cleanPathList 校验 Linux 绝对路径列表：去空、去重、限制数量，挡住换行/空字节。
func cleanPathList(in []string, max int, what string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if len(p) > 4096 {
			return nil, fmt.Errorf("%s过长（>4096）：%s", what, p[:32]+"…")
		}
		if strings.ContainsAny(p, "\r\n\x00") {
			return nil, fmt.Errorf("%s含换行或空字节：%q", what, p)
		}
		if !path.IsAbs(p) {
			return nil, fmt.Errorf("%s必须是绝对路径（以 / 开头）：%q", what, p)
		}
		p = path.Clean(p)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > max {
		return nil, fmt.Errorf("%s过多（%d > %d）", what, len(out), max)
	}
	return out, nil
}

// ---------- 告警渠道 ----------

type alertSettingsView struct {
	Channels          []string `json:"channels"`
	EffectiveChannels []string `json:"effective_channels"`
	SMTPHost          string   `json:"smtp_host"`
	SMTPPort          int      `json:"smtp_port"`
	SMTPUser          string   `json:"smtp_user"`
	HasPassword       bool     `json:"has_password"`
	From              string   `json:"from"`
	To                []string `json:"to"`
	HasWebhook        bool     `json:"has_webhook"`
	WebhookHint       string   `json:"webhook_hint"`
	WebhookFormat     string   `json:"webhook_format"`
	WebhookKeyword    string   `json:"webhook_keyword"`
	HasWebhookSecret  bool     `json:"has_webhook_secret"`
	// WebhookSuggestedFormat 是按已保存 URL 的域名推荐的格式（空 = 认不出）。
	WebhookSuggestedFormat string   `json:"webhook_suggested_format"`
	Warnings               []string `json:"warnings"`
	RuntimePath            string   `json:"runtime_path"`
}

func (s *Server) alertSettingsView() alertSettingsView {
	format, _ := report.NormalizeWebhookFormat(s.Cfg.Notify.WebhookFormat)
	keyword := s.Cfg.Notify.WebhookKeyword
	if strings.TrimSpace(keyword) == "" {
		keyword = report.DefaultWebhookKeyword
	}
	v := alertSettingsView{
		Channels:          s.Cfg.AV.AlertChannels,
		EffectiveChannels: av.AlertChannels(s.Cfg),
		SMTPHost:          s.Cfg.Notify.SMTPHost,
		SMTPPort:          s.Cfg.Notify.SMTPPort,
		SMTPUser:          s.Cfg.Notify.SMTPUser,
		HasPassword:       s.Cfg.Notify.SMTPPassword != "",
		From:              s.Cfg.Notify.From,
		To:                s.Cfg.Notify.To,
		HasWebhook:        strings.TrimSpace(s.Cfg.Notify.Webhook) != "",
		WebhookHint:       maskWebhook(s.Cfg.Notify.Webhook),
		WebhookFormat:     format,
		WebhookKeyword:    keyword,
		HasWebhookSecret:  s.Cfg.Notify.WebhookSecret != "",
		// 只给"推荐"：用户可能用反代域名，最终以手选格式为准。
		WebhookSuggestedFormat: report.SuggestWebhookFormat(s.Cfg.Notify.Webhook),
		Warnings:               alertWarnings(s.Cfg),
		RuntimePath:            config.RuntimeSettingsPath(s.Paths.StateDir),
	}
	if v.Channels == nil {
		v.Channels = []string{}
	}
	if v.To == nil {
		v.To = []string{}
	}
	return v
}

func alertWarnings(cfg *config.Config) []string {
	var w []string
	chs := av.AlertChannels(cfg)
	if len(chs) == 0 {
		w = append(w, "当前没有可用告警通道：配置 webhook，或 SMTP 主机 + 接收人")
		return w
	}
	for _, ch := range chs {
		switch ch {
		case "mail":
			if strings.TrimSpace(cfg.Notify.SMTPHost) == "" {
				w = append(w, "mail 通道缺 SMTP 主机 → 发不出去")
			}
			if len(cfg.Notify.To) == 0 {
				w = append(w, "mail 通道没有接收人 → 发不出去")
			}
			if cfg.Notify.SMTPPort == 25 && !cfg.Report.AllowPlainSMTP {
				w = append(w, "SMTP 端口 25 是明文投递；需在 config.json 打开 report.allow_plain_smtp 才允许")
			}
		case "webhook":
			if strings.TrimSpace(cfg.Notify.Webhook) == "" {
				w = append(w, "webhook 通道缺 URL → 发不出去")
			}
		}
	}
	return w
}

// maskWebhook 只露出 scheme+host，避免把带 token 的路径/查询串回显到浏览器。
func maskWebhook(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "已配置"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

type alertSettingsReq struct {
	Channels       *[]string `json:"channels"`
	SMTPHost       *string   `json:"smtp_host"`
	SMTPPort       *int      `json:"smtp_port"`
	SMTPUser       *string   `json:"smtp_user"`
	SMTPPassword   *string   `json:"smtp_password"`
	From           *string   `json:"from"`
	To             *[]string `json:"to"`
	Webhook        *string   `json:"webhook"`
	WebhookFormat  *string   `json:"webhook_format"`
	WebhookKeyword *string   `json:"webhook_keyword"`
	WebhookSecret  *string   `json:"webhook_secret"`
}

func (s *Server) handleAlertSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.alertSettingsView())
	case http.MethodPost:
		s.updateAlertSettings(w, r)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET/POST")
	}
}

func (s *Server) updateAlertSettings(w http.ResponseWriter, r *http.Request) {
	var req alertSettingsReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 256<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	var (
		channels  []string
		host      string
		smUser    string
		from      string
		webhook   string
		whFormat  string
		whKeyword string
		whSecret  string
		password  string
		to        []string
	)
	if req.Channels != nil {
		v, err := cleanChannels(*req.Channels)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		channels = v
	}
	if req.SMTPHost != nil {
		v, err := cleanHeaderValue(*req.SMTPHost, 255, "SMTP 主机", true)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		host = v
	}
	if req.SMTPUser != nil {
		v, err := cleanHeaderValue(*req.SMTPUser, 255, "SMTP 用户", false)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		smUser = v
	}
	if req.From != nil {
		v, err := cleanHeaderValue(*req.From, 254, "发件人", false)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if v != "" && !strings.Contains(v, "@") {
			writeErr(w, http.StatusBadRequest, "发件人不是邮箱地址: "+v)
			return
		}
		from = v
	}
	if req.Webhook != nil {
		v, err := cleanWebhook(*req.Webhook)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		webhook = v
	}
	if req.WebhookFormat != nil {
		v, err := report.NormalizeWebhookFormat(*req.WebhookFormat)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		whFormat = v
	}
	if req.WebhookKeyword != nil {
		v := strings.TrimSpace(*req.WebhookKeyword)
		if len(v) > 64 {
			writeErr(w, http.StatusBadRequest, "钉钉关键词过长（>64）")
			return
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			writeErr(w, http.StatusBadRequest, "钉钉关键词含换行或空字节")
			return
		}
		whKeyword = v
	}
	if req.WebhookSecret != nil {
		// 与 SMTP 密码同级：不 trim、不回显，只挡换行/空字节。
		if len(*req.WebhookSecret) > 256 {
			writeErr(w, http.StatusBadRequest, "钉钉加签密钥过长（>256）")
			return
		}
		if strings.ContainsAny(*req.WebhookSecret, "\r\n\x00") {
			writeErr(w, http.StatusBadRequest, "钉钉加签密钥含换行或空字节")
			return
		}
		whSecret = *req.WebhookSecret
	}
	if req.SMTPPassword != nil {
		// 密码不 trim：首尾空格可能就是密码的一部分；只挡换行/空字节。
		if len(*req.SMTPPassword) > 256 {
			writeErr(w, http.StatusBadRequest, "SMTP 密码过长（>256）")
			return
		}
		if strings.ContainsAny(*req.SMTPPassword, "\r\n\x00") {
			writeErr(w, http.StatusBadRequest, "SMTP 密码含换行或空字节")
			return
		}
		password = *req.SMTPPassword
	}
	if req.SMTPPort != nil {
		if *req.SMTPPort < 0 || *req.SMTPPort > 65535 {
			writeErr(w, http.StatusBadRequest, "SMTP 端口必须在 0..65535（0 = 默认 587）")
			return
		}
	}
	if req.To != nil {
		v, err := report.ParseRecipients(strings.Join(*req.To, ","))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		to = v
	}

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	rt, err := config.LoadRuntimeSettings(s.Paths.StateDir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取运行期设置失败: "+err.Error())
		return
	}
	if req.Channels != nil {
		s.Cfg.AV.AlertChannels = channels
		rt.Alert.Channels = &channels
	}
	if req.SMTPHost != nil {
		s.Cfg.Notify.SMTPHost = host
		rt.Alert.SMTPHost = &host
	}
	if req.SMTPPort != nil {
		s.Cfg.Notify.SMTPPort = *req.SMTPPort
		rt.Alert.SMTPPort = req.SMTPPort
	}
	if req.SMTPUser != nil {
		s.Cfg.Notify.SMTPUser = smUser
		rt.Alert.SMTPUser = &smUser
	}
	if req.SMTPPassword != nil {
		s.Cfg.Notify.SMTPPassword = password
		rt.Alert.SMTPPassword = &password
	}
	if req.From != nil {
		s.Cfg.Notify.From = from
		rt.Alert.From = &from
	}
	if req.To != nil {
		s.Cfg.Notify.To = to
		rt.Alert.To = &to
	}
	if req.Webhook != nil {
		s.Cfg.Notify.Webhook = webhook
		rt.Alert.Webhook = &webhook
	}
	if req.WebhookFormat != nil {
		s.Cfg.Notify.WebhookFormat = whFormat
		rt.Alert.WebhookFormat = &whFormat
	}
	if req.WebhookKeyword != nil {
		s.Cfg.Notify.WebhookKeyword = whKeyword
		rt.Alert.WebhookKeyword = &whKeyword
	}
	if req.WebhookSecret != nil {
		s.Cfg.Notify.WebhookSecret = whSecret
		rt.Alert.WebhookSecret = &whSecret
	}
	if err := rt.Save(s.Paths.StateDir); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存运行期设置失败: "+err.Error())
		return
	}
	s.Log.Append(audit.Entry{
		Actor: remoteActor(r), Action: "notify.update", Target: "alert-channels", Result: "ok",
		Detail: map[string]any{
			"channels":  s.Cfg.AV.AlertChannels,
			"smtp_host": s.Cfg.Notify.SMTPHost, "smtp_port": s.Cfg.Notify.SMTPPort,
			"smtp_user": s.Cfg.Notify.SMTPUser, "has_password": s.Cfg.Notify.SMTPPassword != "",
			"from": s.Cfg.Notify.From, "to": len(s.Cfg.Notify.To),
			"webhook_set":        strings.TrimSpace(s.Cfg.Notify.Webhook) != "",
			"webhook_format":     s.Cfg.Notify.WebhookFormat,
			"webhook_keyword":    s.Cfg.Notify.WebhookKeyword,
			"webhook_secret_set": s.Cfg.Notify.WebhookSecret != "",
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": s.alertSettingsView()})
}

func cleanChannels(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, c := range in {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" {
			continue
		}
		switch c {
		case "mail", "webhook":
		default:
			return nil, fmt.Errorf("告警通道只支持 mail|webhook：%q", c)
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out, nil
}

func cleanHeaderValue(raw string, max int, what string, forbidSpace bool) (string, error) {
	v := strings.TrimSpace(raw)
	if len(v) > max {
		return "", fmt.Errorf("%s过长（>%d）", what, max)
	}
	if strings.ContainsAny(v, "\r\n\x00") {
		return "", fmt.Errorf("%s含换行或空字节", what)
	}
	if forbidSpace && strings.ContainsAny(v, " \t") {
		return "", fmt.Errorf("%s不能包含空格", what)
	}
	return v, nil
}

func cleanWebhook(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if len(v) > 2048 {
		return "", fmt.Errorf("webhook URL 过长（>2048）")
	}
	if strings.ContainsAny(v, "\r\n\x00") {
		return "", fmt.Errorf("webhook URL 含换行或空字节")
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("webhook 只允许合法的 http(s) URL：%q", v)
	}
	return v, nil
}

// ---------- GeoIP 开关与数据源 ----------

type geoSettingsReq struct {
	Enabled     *bool     `json:"enabled"`
	Source      *string   `json:"source"`
	Mode        *string   `json:"mode"`
	Granularity *string   `json:"granularity"`
	Countries   *[]string `json:"countries"`
	Provinces   *[]string `json:"provinces"`
	Cities      *[]string `json:"cities"`
	ASNs        *[]int    `json:"asns"`
	// NoBuild 只保存设置、不顺手触发生成：清理历史粒度参数或只切开关时使用。
	NoBuild bool `json:"no_build"`
}

func (s *Server) handleGeoSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.geoStatusView())
	case http.MethodPost:
		s.updateGeoSettings(w, r)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET/POST")
	}
}

func (s *Server) updateGeoSettings(w http.ResponseWriter, r *http.Request) {
	var req geoSettingsReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	source := ""
	if req.Source != nil {
		source = strings.ToLower(strings.TrimSpace(*req.Source))
		switch source {
		case "auto", "maxmind", "local":
		default:
			writeErr(w, http.StatusBadRequest, "geo.source 必须是 auto|maxmind|local："+source)
			return
		}
	}
	// mode=off 是界面上的"关闭"：只关开关，不写进 config 的 mode（config 只认两种模式）。
	mode := ""
	if req.Mode != nil {
		mode = strings.ToLower(strings.TrimSpace(*req.Mode))
		switch mode {
		case "deny-only", "allow-only", "off":
		default:
			writeErr(w, http.StatusBadRequest, "geo.mode 只支持 deny-only|allow-only|off："+mode)
			return
		}
	}
	// 粒度：省/市字段只有 City 库才有，所以 province/city 都必须装 City 库。
	gran := ""
	if req.Granularity != nil {
		gran = strings.ToLower(strings.TrimSpace(*req.Granularity))
		switch gran {
		case "country", "province", "city":
		default:
			writeErr(w, http.StatusBadRequest,
				"geo.granularity 只支持 country|province|city（ASN 请通过策略条目或 ASN 构建面板处理）")
			return
		}
	}
	var countries, provinces, cities []string
	var asns []int
	if req.Countries != nil {
		v, err := cleanGeoCountries(*req.Countries)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		countries = v
	}
	if req.Provinces != nil {
		for _, p := range *req.Provinces {
			v, err := cleanHeaderValue(p, 64, "省/州名", false)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if v != "" {
				provinces = append(provinces, v)
			}
		}
		if len(provinces) > 20 {
			writeErr(w, http.StatusBadRequest, "省/州名最多 20 个")
			return
		}
	}
	if req.Cities != nil {
		for _, p := range *req.Cities {
			v, err := cleanHeaderValue(p, 64, "市名", false)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if v != "" {
				cities = append(cities, v)
			}
		}
		if len(cities) > 20 {
			writeErr(w, http.StatusBadRequest, "市名最多 20 个")
			return
		}
	}
	if req.ASNs != nil {
		if len(*req.ASNs) == 0 {
			asns = []int{}
		} else {
			v, err := cleanASNs(*req.ASNs, nil)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			asns = v
		}
	}

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	rt, err := config.LoadRuntimeSettings(s.Paths.StateDir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取运行期设置失败: "+err.Error())
		return
	}
	enabled := s.Cfg.GeoEnabled()
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if mode != "" {
		enabled = mode != "off"
	}
	// 省/市粒度必须有具体名称，否则生成出来的集合筛选不到任何行。
	effGran := s.Cfg.Geo.Granularity
	if gran != "" {
		effGran = gran
	}
	effProvinces := s.Cfg.Geo.Provinces
	if req.Provinces != nil {
		effProvinces = provinces
	}
	effCities := s.Cfg.Geo.Cities
	if req.Cities != nil {
		effCities = cities
	}
	// 省/市参数只在对应粒度有意义：切回国家级时清掉上一轮残留
	// （旧版按省生成会留下 provinces:["JIANGSU"]），让 runtime-settings.json 与实际生成口径一致。
	if effGran == "country" && (len(effProvinces) > 0 || len(effCities) > 0) {
		provinces, cities = []string{}, []string{}
		effProvinces, effCities = provinces, cities
		req.Provinces, req.Cities = &provinces, &cities
	}
	// 省级粒度下城市参数同样不生效，清掉免得上一次的市名继续留在运行期设置里。
	if effGran == "province" && len(effCities) > 0 {
		cities = []string{}
		effCities = cities
		req.Cities = &cities
	}
	if effGran == "province" && len(effProvinces) == 0 {
		writeErr(w, http.StatusBadRequest,
			"粒度选了『省份』但没填省/州名：填一个州名（如 Guangdong，按库里的写法精确匹配），或把粒度改回『国家』")
		return
	}
	if effGran == "city" && len(effProvinces) == 0 {
		writeErr(w, http.StatusBadRequest,
			"粒度选了『城市』但没填省/州：库里同名城市可能跨省，必须同时给省/州（如 Jiangsu + Nanjing）")
		return
	}
	if effGran == "city" && len(effCities) == 0 {
		writeErr(w, http.StatusBadRequest,
			"粒度选了『城市』但没填市名：填一个市名（如 Shenzhen，按 City 库里的写法精确匹配），或把粒度改回『省份/国家』")
		return
	}

	s.Cfg.Geo.Enabled = &enabled
	rt.Geo.Enabled = &enabled
	if mode != "" && mode != "off" {
		s.Cfg.Geo.Mode = mode
		rt.Geo.Mode = &mode
	}
	if gran != "" {
		s.Cfg.Geo.Granularity = gran
		rt.Geo.Granularity = &gran
	}
	if req.Countries != nil {
		s.Cfg.Geo.Countries = countries
		rt.Geo.Countries = &countries
	}
	if req.Provinces != nil {
		s.Cfg.Geo.Provinces = provinces
		rt.Geo.Provinces = &provinces
	}
	if req.Cities != nil {
		s.Cfg.Geo.Cities = cities
		rt.Geo.Cities = &cities
	}
	if req.ASNs != nil {
		s.Cfg.Geo.ASNs = asns
		rt.Geo.ASNs = &asns
	}
	if req.Source != nil {
		s.Cfg.Geo.Source = source
		rt.Geo.Source = &source
	}
	if err := rt.Save(s.Paths.StateDir); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存运行期设置失败: "+err.Error())
		return
	}
	s.Log.Append(audit.Entry{
		Actor: remoteActor(r), Action: "geo.settings.update", Target: "geo", Result: "ok",
		Detail: map[string]any{
			"enabled": s.Cfg.GeoEnabled(), "source": s.Cfg.Geo.Source, "mode": s.Cfg.Geo.Mode,
			"granularity": s.Cfg.Geo.Granularity, "countries": s.Cfg.Geo.Countries,
			"provinces": len(s.Cfg.Geo.Provinces),
		},
	})

	resp := map[string]any{"ok": true, "status": s.geoStatusView()}
	var warnings []string
	// 保存后立刻按当前库生成集合：不装库/没勾国家/已关闭时都要说清下一步，不能静默。
	// no_build 用于只改开关/清理历史粒度参数，避免顺手把旧配置重新生成一遍。
	switch {
	case req.NoBuild:
	case !s.Cfg.GeoEnabled():
		warnings = append(warnings, "GeoIP 已关闭：设置已保存，但不会生成集合")
	case len(s.Cfg.Geo.Countries) == 0:
		warnings = append(warnings, "还没选国家：勾选常用国家或手填两位国家码，再保存一次就会按当前库生成集合")
	default:
		buildKind := geo.KindCountry
		if s.Cfg.Geo.Granularity == "province" || s.Cfg.Geo.Granularity == "city" {
			// 省/市字段只有 City 库才有；用 Country 库生成会一条都匹配不到。
			buildKind = geo.KindCity
		}
		dataFile := s.geoFileForKind(buildKind)
		fi, statErr := os.Stat(dataFile)
		if statErr != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			warnings = append(warnings, fmt.Sprintf(
				"未装库：当前粒度 %s 需要 %s 库，先在上面下载（或配置本地 CSV）再回来保存；找不到 %s",
				s.Cfg.Geo.Granularity, geo.EditionFor(buildKind), dataFile))
			break
		}
		province, city := "", ""
		// 城市层级也必须带省/州：库里的城市名可能跨省，键是 国家-省-市 三段。
		if s.Cfg.Geo.Granularity == "province" || s.Cfg.Geo.Granularity == "city" {
			if len(s.Cfg.Geo.Provinces) > 0 {
				province = s.Cfg.Geo.Provinces[0]
			}
		}
		if s.Cfg.Geo.Granularity == "city" && len(s.Cfg.Geo.Cities) > 0 {
			city = s.Cfg.Geo.Cities[0]
		}
		// 表头行会因为 IP 解析失败被自然跳过，所以固定 skip_header=false，
		// 免得不带表头的本地 CSV 被吃掉第一行真实数据。
		job, jerr := s.launchGeoBuild(remoteActor(r), dataFile, buildKind, s.Cfg.Geo.Countries, nil,
			"", province, city, false, s.Cfg.Geo.Mode)
		if jerr != nil {
			warnings = append(warnings, "设置已保存，但没能启动生成："+jerr.Error())
			break
		}
		resp["job"] = job
		resp["hint"] = "已按当前库启动生成；轮询 /api/v1/geo/build/status?id=" + job.ID
	}
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	writeJSON(w, http.StatusOK, resp)
}

// cleanGeoCountries 校验 ISO-3166 alpha-2 国家码：去空、大写、去重、限 50 个。
func cleanGeoCountries(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, c := range in {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c == "" {
			continue
		}
		if len(c) != 2 || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' {
			return nil, fmt.Errorf("国家代码必须是两位字母（ISO-3166 alpha-2）：%q", c)
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	if len(out) > 50 {
		return nil, fmt.Errorf("一次最多 50 个国家（当前 %d）", len(out))
	}
	return out, nil
}
