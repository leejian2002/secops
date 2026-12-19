// scanwatch.go：管理台的可疑扫描入口。
//
// 边界（与 CLI/守护进程一致）：
//   - 读的是 daemon 写下的 scanwatch-*.json，页面自己不算滑窗；
//   - 改配置只写 runtime-settings.json（0600）并立即改内存配置，下一轮轮询生效；
//   - 「忽略」只让本机不再对这个 IP 告警（写忽略名单 + 审计），不动防火墙；
//   - 「加白名单」不在本文件里实现：页面走既有 /api/v1/fw/policy/entries，
//     仍然要过 60 秒确认窗口，页面永远不会直接执行 nft。
package api

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"

	"secops/internal/audit"
	"secops/internal/av"
	"secops/internal/config"
	"secops/internal/f2b"
	"secops/internal/scanwatch"
)

// scanWatchEventView 是一条事件的展示形态：原始 IP（供"加白"按钮使用）+
// 脱敏 IP（页面提示与审计同一口径）。
type scanWatchEventView struct {
	scanwatch.Record
	IPMasked string `json:"ip_masked"`
	Ignored  bool   `json:"ignored"`
}

type scanWatchView struct {
	Enabled         bool     `json:"enabled"`
	Logs            []string `json:"logs"`
	LogFormat       string   `json:"log_format"`
	PollSeconds     int      `json:"poll_seconds"`
	WindowSeconds   int      `json:"window_seconds"`
	MinRequests     int      `json:"min_requests"`
	ErrorRatio      float64  `json:"error_ratio"`
	RhythmCV        float64  `json:"rhythm_cv"`
	CooldownMinutes int      `json:"cooldown_minutes"`
	RDNS            bool     `json:"rdns"`
	ReadGzip        bool     `json:"read_gzip"`

	RuntimePath string `json:"runtime_path"`
	StatusPath  string `json:"status_path"`
	EventsPath  string `json:"events_path"`
	IgnorePath  string `json:"ignore_path"`

	Status      *scanwatch.Status    `json:"status"`
	StatusError string               `json:"status_error,omitempty"`
	Events      []scanWatchEventView `json:"events"`
	Total       int                  `json:"total_detected"`
	Ignored     []string             `json:"ignored"`
	// WhitelistedSuppressed 是近期被"加白名单"抑制、因而未在 events 里展示的条目数。
	// 事件仍在事件库（审计留痕），只是不呈现给界面。
	WhitelistedSuppressed int `json:"whitelisted_suppressed"`

	AlertChannels []string `json:"alert_channels"`
	Warnings      []string `json:"warnings,omitempty"`
}

func (s *Server) scanWatchView(limit int) scanWatchView {
	sw := s.Cfg.ScanWatch
	v := scanWatchView{
		Enabled:         sw.Enabled,
		Logs:            append([]string{}, sw.Logs...),
		LogFormat:       sw.LogFormat,
		PollSeconds:     sw.PollSeconds,
		WindowSeconds:   sw.WindowSeconds,
		MinRequests:     sw.MinRequests,
		ErrorRatio:      sw.ErrorRatio,
		RhythmCV:        sw.RhythmCV,
		CooldownMinutes: sw.CooldownMinutes,
		RDNS:            sw.RDNS,
		ReadGzip:        sw.ReadGzip,
		RuntimePath:     config.RuntimeSettingsPath(s.Paths.StateDir),
		StatusPath:      scanwatch.StatusPath(s.Paths.StateDir),
		EventsPath:      scanwatch.EventStorePath(s.Paths.StateDir),
		IgnorePath:      scanwatch.IgnoreListPath(s.Paths.StateDir),
		Events:          []scanWatchEventView{},
		Ignored:         []string{},
		AlertChannels:   av.AlertChannels(s.Cfg),
	}
	if st, err := scanwatch.LoadStatus(v.StatusPath); err == nil {
		v.Status = st
	} else {
		v.StatusError = err.Error()
	}
	ign, err := scanwatch.LoadIgnoreList(v.IgnorePath)
	if err != nil {
		v.Warnings = append(v.Warnings, "读取忽略名单失败: "+err.Error())
		ign = &scanwatch.IgnoreList{}
	}
	if len(ign.IPs) > 0 {
		v.Ignored = append([]string{}, ign.IPs...)
	}
	store, err := scanwatch.LoadEventStore(v.EventsPath)
	if err != nil {
		v.Warnings = append(v.Warnings, "读取事件库失败: "+err.Error())
		store = &scanwatch.EventStore{}
	}
	v.Total = store.Total
	// 白名单 IP 的条目不在界面呈现（事件仍留在事件库留痕），并统计被抑制数。
	wl := scanwatch.LoadWhitelist(s.Paths.PolicyDir)
	for _, rec := range store.Recent(limit) {
		if wl.Contains(rec.IP) {
			v.WhitelistedSuppressed++
			continue
		}
		v.Events = append(v.Events, scanWatchEventView{
			Record:   rec,
			IPMasked: f2b.MaskIP(rec.IP),
			Ignored:  ign.Contains(rec.IP),
		})
	}

	// 三条"开了却没效果"的提示：没通道、daemon 没在采、日志路径不存在。
	if sw.Enabled && len(v.AlertChannels) == 0 {
		v.Warnings = append(v.Warnings, "没有可用告警通道：事件只会写审计，不会通知到人（先在「通知与情报 → 告警渠道」配 webhook 或 SMTP）")
	}
	if sw.Enabled && (v.Status == nil || !v.Status.Enabled) {
		v.Warnings = append(v.Warnings, "secopsd 还没有开始采集：刚保存后最多等一个轮询间隔；长期如此请确认 secopsd 在运行")
	}
	for _, p := range sw.Logs {
		if _, err := os.Stat(p); err != nil {
			v.Warnings = append(v.Warnings,
				"日志不存在："+p+"（nginx 的 log_format secops 需先落到这个路径；路径写错时这里永远是空的）")
		}
	}
	if v.Status != nil && v.Status.LastError != "" {
		v.Warnings = append(v.Warnings, "上一次读取出错："+v.Status.LastError)
	}
	return v
}

func (s *Server) handleScanWatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	limit := 20
	if q := strings.TrimSpace(r.URL.Query().Get("n")); q != "" {
		if n, err := strconv.Atoi(q); err == nil {
			limit = n
		}
	}
	if limit < 1 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	writeJSON(w, http.StatusOK, s.scanWatchView(limit))
}

type scanWatchSettingsReq struct {
	Enabled         *bool     `json:"enabled"`
	Logs            *[]string `json:"logs"`
	PollSeconds     *int      `json:"poll_seconds"`
	WindowSeconds   *int      `json:"window_seconds"`
	MinRequests     *int      `json:"min_requests"`
	ErrorRatio      *float64  `json:"error_ratio"`
	RhythmCV        *float64  `json:"rhythm_cv"`
	CooldownMinutes *int      `json:"cooldown_minutes"`
	RDNS            *bool     `json:"rdns"`
	ReadGzip        *bool     `json:"read_gzip"`
}

func (s *Server) handleScanWatchSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req scanWatchSettingsReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}

	// 先在一份副本上合并 + 跑完整 Validate：阈值范围、路径必须绝对、去重口径
	// 都与启动时完全一致，避免"Web 能存、重启起不来"。
	next := s.Cfg.ScanWatch
	if req.Enabled != nil {
		next.Enabled = *req.Enabled
	}
	if req.Logs != nil {
		logs, err := cleanPathList(*req.Logs, 8, "日志路径")
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(logs) == 0 {
			writeErr(w, http.StatusBadRequest, "至少需要一个日志路径")
			return
		}
		next.Logs = logs
	}
	if req.PollSeconds != nil {
		next.PollSeconds = *req.PollSeconds
	}
	if req.WindowSeconds != nil {
		next.WindowSeconds = *req.WindowSeconds
	}
	if req.MinRequests != nil {
		next.MinRequests = *req.MinRequests
	}
	if req.ErrorRatio != nil {
		next.ErrorRatio = *req.ErrorRatio
	}
	if req.RhythmCV != nil {
		next.RhythmCV = *req.RhythmCV
	}
	if req.CooldownMinutes != nil {
		next.CooldownMinutes = *req.CooldownMinutes
	}
	if req.RDNS != nil {
		next.RDNS = *req.RDNS
	}
	if req.ReadGzip != nil {
		next.ReadGzip = *req.ReadGzip
	}
	tmp := *s.Cfg
	tmp.ScanWatch = next
	if err := tmp.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, "配置校验失败: "+err.Error())
		return
	}
	next = tmp.ScanWatch

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	rt, err := config.LoadRuntimeSettings(s.Paths.StateDir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取运行期设置失败: "+err.Error())
		return
	}
	s.Cfg.ScanWatch = next
	// 只记录用户实际提交过的项；没提交的保持 runtime-settings.json 里的原值。
	if req.Enabled != nil {
		v := next.Enabled
		rt.ScanWatch.Enabled = &v
	}
	if req.Logs != nil {
		v := append([]string{}, next.Logs...)
		rt.ScanWatch.Logs = &v
	}
	if req.PollSeconds != nil {
		v := next.PollSeconds
		rt.ScanWatch.PollSeconds = &v
	}
	if req.WindowSeconds != nil {
		v := next.WindowSeconds
		rt.ScanWatch.WindowSeconds = &v
	}
	if req.MinRequests != nil {
		v := next.MinRequests
		rt.ScanWatch.MinRequests = &v
	}
	if req.ErrorRatio != nil {
		v := next.ErrorRatio
		rt.ScanWatch.ErrorRatio = &v
	}
	if req.RhythmCV != nil {
		v := next.RhythmCV
		rt.ScanWatch.RhythmCV = &v
	}
	if req.CooldownMinutes != nil {
		v := next.CooldownMinutes
		rt.ScanWatch.CooldownMinutes = &v
	}
	if req.RDNS != nil {
		v := next.RDNS
		rt.ScanWatch.RDNS = &v
	}
	if req.ReadGzip != nil {
		v := next.ReadGzip
		rt.ScanWatch.ReadGzip = &v
	}
	if err := rt.Save(s.Paths.StateDir); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存运行期设置失败: "+err.Error())
		return
	}
	s.Log.Append(audit.Entry{
		Actor: remoteActor(r), Action: "scanwatch.settings", Target: "scanwatch", Result: "ok",
		Detail: map[string]any{
			"enabled": next.Enabled, "logs": len(next.Logs),
			"poll_seconds": next.PollSeconds, "window_seconds": next.WindowSeconds,
			"min_requests": next.MinRequests, "error_ratio": next.ErrorRatio,
			"rhythm_cv": next.RhythmCV, "cooldown_minutes": next.CooldownMinutes,
			"rdns": next.RDNS, "read_gzip": next.ReadGzip,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": s.scanWatchView(200)})
}

type scanWatchIgnoreReq struct {
	IP     string `json:"ip"`
	Ignore *bool  `json:"ignore"`
}

func (s *Server) handleScanWatchIgnore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req scanWatchIgnoreReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	ip := strings.TrimSpace(req.IP)
	if net.ParseIP(ip) == nil {
		writeErr(w, http.StatusBadRequest, "不是合法 IP: "+ip)
		return
	}
	on := true
	if req.Ignore != nil {
		on = *req.Ignore
	}
	path := scanwatch.IgnoreListPath(s.Paths.StateDir)
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	list, err := scanwatch.LoadIgnoreList(path)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取忽略名单失败: "+err.Error())
		return
	}
	changed := list.Set(ip, on)
	if changed {
		if err := list.Save(path); err != nil {
			writeErr(w, http.StatusInternalServerError, "保存忽略名单失败: "+err.Error())
			return
		}
	}
	// 审计只写脱敏 IP：忽略是"降低噪音"，不是封禁，不需要留下原始地址。
	s.Log.Append(audit.Entry{
		Actor: remoteActor(r), Action: "scanwatch.ignore", Target: f2b.MaskIP(ip),
		Result: "ok", Detail: map[string]any{"ignored": on, "changed": changed},
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ignored": list.IPs, "changed": changed})
}
