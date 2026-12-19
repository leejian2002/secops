// netwatch.go：管理台的网络层端口扫描识别入口。
//
// 与 scanwatch 同构：读 daemon 写下的 netwatch-*.json；改配置只写
// runtime-settings.json（0600）并立即改内存配置，下一轮轮询生效。
// 忽略名单复用 scanwatch 的 scanwatch-ignored.json（两边共用一套抑制口径）。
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
	"secops/internal/netwatch"
	"secops/internal/scanwatch"
)

// netWatchEventView 是一条事件的展示形态。
type netWatchEventView struct {
	netwatch.Record
	IPMasked string `json:"ip_masked"`
	Ignored  bool   `json:"ignored"`
}

type netWatchView struct {
	Enabled         bool   `json:"enabled"`
	Source          string `json:"source"`
	NftLogPath      string `json:"nft_log_path"`
	ConntrackPath   string `json:"conntrack_path"`
	PollSeconds     int    `json:"poll_seconds"`
	WindowSeconds   int    `json:"window_seconds"`
	MinPorts        int    `json:"min_ports"`
	MinConns        int    `json:"min_conns"`
	Proto           string `json:"proto"`
	CooldownMinutes int    `json:"cooldown_minutes"`
	RDNS            bool   `json:"rdns"`
	ReadGzip        bool   `json:"read_gzip"`

	RuntimePath string `json:"runtime_path"`
	StatusPath  string `json:"status_path"`
	EventsPath  string `json:"events_path"`

	Status      *netwatch.Status     `json:"status"`
	StatusError string               `json:"status_error,omitempty"`
	Events      []netWatchEventView  `json:"events"`
	Total       int                  `json:"total_detected"`
	Ignored     []string             `json:"ignored"`

	AlertChannels []string `json:"alert_channels"`
	Warnings      []string `json:"warnings,omitempty"`
}

func (s *Server) netWatchView(limit int) netWatchView {
	nw := s.Cfg.NetWatch
	v := netWatchView{
		Enabled:         nw.Enabled,
		Source:          nw.Source,
		NftLogPath:      nw.NftLogPath,
		ConntrackPath:   nw.ConntrackPath,
		PollSeconds:     nw.PollSeconds,
		WindowSeconds:   nw.WindowSeconds,
		MinPorts:        nw.MinPorts,
		MinConns:        nw.MinConns,
		Proto:           nw.Proto,
		CooldownMinutes: nw.CooldownMinutes,
		RDNS:            nw.RDNS,
		ReadGzip:        nw.ReadGzip,
		RuntimePath:     config.RuntimeSettingsPath(s.Paths.StateDir),
		StatusPath:      netwatch.StatusPath(s.Paths.StateDir),
		EventsPath:      netwatch.EventStorePath(s.Paths.StateDir),
		Events:          []netWatchEventView{},
		Ignored:         []string{},
		AlertChannels:   av.AlertChannels(s.Cfg),
	}
	if st, err := netwatch.LoadStatus(v.StatusPath); err == nil {
		v.Status = st
	} else {
		v.StatusError = err.Error()
	}
	// 忽略名单复用 scanwatch 的同一份，两边共用一套抑制口径。
	ign, err := scanwatch.LoadIgnoreList(scanwatch.IgnoreListPath(s.Paths.StateDir))
	if err != nil {
		v.Warnings = append(v.Warnings, "读取忽略名单失败: "+err.Error())
		ign = &scanwatch.IgnoreList{}
	}
	if len(ign.IPs) > 0 {
		v.Ignored = append([]string{}, ign.IPs...)
	}
	store, err := netwatch.LoadEventStore(v.EventsPath)
	if err != nil {
		v.Warnings = append(v.Warnings, "读取事件库失败: "+err.Error())
		store = &netwatch.EventStore{}
	}
	v.Total = store.Total
	wl := scanwatch.LoadWhitelist(s.Paths.PolicyDir)
	for _, rec := range store.Recent(limit) {
		if wl.Contains(rec.IP) || ign.Contains(rec.IP) {
			continue
		}
		v.Events = append(v.Events, netWatchEventView{
			Record:   rec,
			IPMasked: f2b.MaskIP(rec.IP),
			Ignored:  ign.Contains(rec.IP),
		})
	}

	if nw.Enabled && len(v.AlertChannels) == 0 {
		v.Warnings = append(v.Warnings, "没有可用告警通道：事件只会写审计，不会通知到人（先在「通知与情报 → 告警渠道」配 webhook 或 SMTP）")
	}
	if nw.Enabled && (v.Status == nil || !v.Status.Enabled) {
		v.Warnings = append(v.Warnings, "secopsd 还没有开始采集：刚保存后最多等一个轮询间隔；长期如此请确认 secopsd 在运行")
	}
	if nw.Source == "nft-log" {
		if _, err := os.Stat(nw.NftLogPath); err != nil {
			v.Warnings = append(v.Warnings,
				"nft 日志不存在："+nw.NftLogPath+"（需先配置 nftables 日志落到该路径；路径写错时这里永远是空的）")
		}
	}
	if v.Status != nil && v.Status.LastError != "" {
		v.Warnings = append(v.Warnings, "上一次读取出错："+v.Status.LastError)
	}
	return v
}

func (s *Server) handleNetWatch(w http.ResponseWriter, r *http.Request) {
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
	writeJSON(w, http.StatusOK, s.netWatchView(limit))
}

type netWatchSettingsReq struct {
	Enabled         *bool   `json:"enabled"`
	Source          *string `json:"source"`
	NftLogPath      *string `json:"nft_log_path"`
	ConntrackPath   *string `json:"conntrack_path"`
	PollSeconds     *int    `json:"poll_seconds"`
	WindowSeconds   *int    `json:"window_seconds"`
	MinPorts        *int    `json:"min_ports"`
	MinConns        *int    `json:"min_conns"`
	Proto           *string `json:"proto"`
	CooldownMinutes *int    `json:"cooldown_minutes"`
	RDNS            *bool   `json:"rdns"`
	ReadGzip        *bool   `json:"read_gzip"`
}

func (s *Server) handleNetWatchSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req netWatchSettingsReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}

	next := s.Cfg.NetWatch
	if req.Enabled != nil {
		next.Enabled = *req.Enabled
	}
	if req.Source != nil {
		next.Source = strings.ToLower(strings.TrimSpace(*req.Source))
	}
	if req.NftLogPath != nil {
		next.NftLogPath = strings.TrimSpace(*req.NftLogPath)
	}
	if req.ConntrackPath != nil {
		next.ConntrackPath = strings.TrimSpace(*req.ConntrackPath)
	}
	if req.PollSeconds != nil {
		next.PollSeconds = *req.PollSeconds
	}
	if req.WindowSeconds != nil {
		next.WindowSeconds = *req.WindowSeconds
	}
	if req.MinPorts != nil {
		next.MinPorts = *req.MinPorts
	}
	if req.MinConns != nil {
		next.MinConns = *req.MinConns
	}
	if req.Proto != nil {
		next.Proto = strings.ToLower(strings.TrimSpace(*req.Proto))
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
	tmp.NetWatch = next
	if err := tmp.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, "配置校验失败: "+err.Error())
		return
	}
	next = tmp.NetWatch

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	rt, err := config.LoadRuntimeSettings(s.Paths.StateDir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取运行期设置失败: "+err.Error())
		return
	}
	s.Cfg.NetWatch = next
	if req.Enabled != nil {
		v := next.Enabled
		rt.NetWatch.Enabled = &v
	}
	if req.Source != nil {
		v := next.Source
		rt.NetWatch.Source = &v
	}
	if req.NftLogPath != nil {
		v := next.NftLogPath
		rt.NetWatch.NftLogPath = &v
	}
	if req.ConntrackPath != nil {
		v := next.ConntrackPath
		rt.NetWatch.ConntrackPath = &v
	}
	if req.PollSeconds != nil {
		v := next.PollSeconds
		rt.NetWatch.PollSeconds = &v
	}
	if req.WindowSeconds != nil {
		v := next.WindowSeconds
		rt.NetWatch.WindowSeconds = &v
	}
	if req.MinPorts != nil {
		v := next.MinPorts
		rt.NetWatch.MinPorts = &v
	}
	if req.MinConns != nil {
		v := next.MinConns
		rt.NetWatch.MinConns = &v
	}
	if req.Proto != nil {
		v := next.Proto
		rt.NetWatch.Proto = &v
	}
	if req.CooldownMinutes != nil {
		v := next.CooldownMinutes
		rt.NetWatch.CooldownMinutes = &v
	}
	if req.RDNS != nil {
		v := next.RDNS
		rt.NetWatch.RDNS = &v
	}
	if req.ReadGzip != nil {
		v := next.ReadGzip
		rt.NetWatch.ReadGzip = &v
	}
	if err := rt.Save(s.Paths.StateDir); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存运行期设置失败: "+err.Error())
		return
	}
	s.Log.Append(audit.Entry{
		Actor: remoteActor(r), Action: "netwatch.settings", Target: "netwatch", Result: "ok",
		Detail: map[string]any{
			"enabled": next.Enabled, "source": next.Source,
			"poll_seconds": next.PollSeconds, "window_seconds": next.WindowSeconds,
			"min_ports": next.MinPorts, "min_conns": next.MinConns,
			"proto": next.Proto, "cooldown_minutes": next.CooldownMinutes,
			"rdns": next.RDNS, "read_gzip": next.ReadGzip,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": s.netWatchView(200)})
}

type netWatchIgnoreReq struct {
	IP     string `json:"ip"`
	Ignore *bool  `json:"ignore"`
}

func (s *Server) handleNetWatchIgnore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req netWatchIgnoreReq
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
	// 复用 scanwatch 的忽略名单，两边共用一套抑制口径。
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
	s.Log.Append(audit.Entry{
		Actor: remoteActor(r), Action: "netwatch.ignore", Target: f2b.MaskIP(ip),
		Result: "ok", Detail: map[string]any{"ignored": on, "changed": changed},
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ignored": list.IPs, "changed": changed})
}
