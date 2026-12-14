// f2b.go：管理台的 fail2ban 入口。
//
// 只做三件事：读状态（jail 列表、各自封禁数）、"把内置模板落成一个 jail"、
// 以及"未安装时一键装包"。落盘时先渲染 → 写 jail.d（自建 filter 同时写 filter.d）
// → fail2ban-client -t 校验，校验失败自动恢复原文件；Web 不直接调用 systemctl，
// 也不改发行版自带的 filter。
//
// 安装是异步任务：包管理器可能跑几分钟，HTTP 只负责启动并返回任务号；
// 它只装包 + 启动发行版服务，不写 jail、不改防火墙，审计里也不记任何 IP。

package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/f2b"
	"secops/internal/fw"
)

const f2bInstallJobKind = "f2b.install"

type f2bTemplateView struct {
	f2b.Params
	CustomFilter     bool   `json:"custom_filter"`
	FilterPath       string `json:"filter_path"`
	FilterPresent    bool   `json:"filter_present"`
	JailPath         string `json:"jail_path"`
	JailPresent      bool   `json:"jail_present"`
	CurrentEnabled   bool   `json:"current_enabled"`
	Active           bool   `json:"active"`
	RequiresIgnoreIP bool   `json:"requires_ignoreip"`
}

type f2bStatusView struct {
	Enabled   bool              `json:"enabled"`
	Available bool              `json:"available"`
	JailDir   string            `json:"jail_dir"`
	FilterDir string            `json:"filter_dir"`
	Running   bool              `json:"running"`
	Version   string            `json:"version,omitempty"`
	Error     string            `json:"error,omitempty"`
	Jails     []f2b.Jail        `json:"jails"`
	Templates []f2bTemplateView `json:"templates"`
	// RealIP 是 nginx 真实 IP 还原的检测结果：没配时 fail2ban 看到的是 CDN 回源地址。
	RealIP f2b.RealIPInfo `json:"real_ip"`
	// Warnings 是"照默认配置上线会出事"的提示，页面必须原样展示。
	Warnings []string `json:"warnings,omitempty"`
	// RecentBans 是 fail2ban.log 末尾的封禁命中（IP 已脱敏）。
	RecentBans      []f2b.BanEvent `json:"recent_bans"`
	RecentBansError string         `json:"recent_bans_error,omitempty"`
	NftTables       []string       `json:"f2b_nft_tables,omitempty"`

	ServiceActive  bool       `json:"service_active"`
	InstallRunning *jobState  `json:"install_running,omitempty"`
	InstallRecent  []jobState `json:"install_recent,omitempty"`
}

func (s *Server) f2bStatusView() f2bStatusView {
	v := f2bStatusView{
		Enabled:   s.Cfg.F2B.Enabled,
		Available: f2b.Available(),
		JailDir:   s.Cfg.F2B.JailDir,
		FilterDir: s.Cfg.F2B.FilterDir,
		Jails:     []f2b.Jail{},
	}
	active := map[string]bool{}
	if v.Available {
		v.ServiceActive = f2b.ServiceActive()
		if st, err := f2b.GetStatus(); err == nil {
			v.Running = st.Running
			v.Version = st.Version
			v.Jails = st.Jails
			for _, j := range st.Jails {
				active[j.Name] = true
			}
		} else {
			v.Error = err.Error()
		}
		// 守护进程没跑时 GetStatus 会提前返回，版本号要单独取一次，
		// 否则界面只能显示"已安装但未运行"却说不出版本。
		if v.Version == "" {
			v.Version = f2b.ClientVersion()
		}
	} else {
		v.Error = "未找到 fail2ban-client（未安装 fail2ban）"
	}
	if j, ok := s.jobReg().running(f2bInstallJobKind); ok {
		v.InstallRunning = &j
	}
	v.InstallRecent = s.jobReg().listKind(f2bInstallJobKind, 3)

	// 两条"照默认配置上线会出事"的提示：CDN 回源 IP 误封、iptables legacy 看错表。
	v.RealIP = f2b.DetectRealIP()
	if v.RealIP.Checked && !v.RealIP.Configured {
		v.Warnings = append(v.Warnings,
			"nginx 未配置 set_real_ip_from/real_ip_header：站点前面若有 CDN/反向代理，fail2ban 看到的是回源 IP，"+
				"达到阈值会封掉整个 CDN（表现是“网站全挂”）。请先还原真实 IP，再用 f2b dryrun 回放 access.secops.log 确认 <HOST> 是访客 IP")
	}
	backend := fw.Probe()
	if backend.IPTablesKind == "legacy" {
		v.Warnings = append(v.Warnings,
			"本机 iptables 是 legacy 后端：nginx-secops-* 模板用 nftables-multiport，规则写在 nft 表 f2b-*（`iptables -L -n` 看不到），"+
				"排查请用 `nft list ruleset`；它和 secops 自己的 `inet secops` 表互不覆盖")
		if backend.NftBin == "" {
			v.Warnings = append(v.Warnings,
				"legacy iptables 且没有 nft 命令：nftables-multiport 会静默失效，请改用 iptables-multiport 或先装 nftables")
		}
	}

	v.RecentBans = []f2b.BanEvent{}
	if bans, err := f2b.RecentBans(s.Cfg.F2B.LogPath, 20); err == nil {
		if bans != nil {
			v.RecentBans = bans
		}
	} else {
		v.RecentBansError = err.Error()
	}
	if ts, err := f2b.NftTables(); err == nil {
		v.NftTables = ts
	}

	names := make([]string, 0)
	tmpls := f2b.Templates()
	for name := range tmpls {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := tmpls[name]
		_, custom := f2b.Filters()[p.Filter]
		filterPath := filepath.Join(v.FilterDir, p.Filter+".conf")
		jailPath := filepath.Join(v.JailDir, p.Name+".local")
		jailPresent := fileExists(jailPath)
		v.Templates = append(v.Templates, f2bTemplateView{
			Params:           p,
			CustomFilter:     custom,
			FilterPath:       filterPath,
			FilterPresent:    fileExists(filterPath),
			JailPath:         jailPath,
			JailPresent:      jailPresent,
			CurrentEnabled:   jailPresent && jailEnabled(jailPath),
			Active:           active[name],
			RequiresIgnoreIP: f2b.RequiresIgnoreIP(name),
		})
	}
	return v
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// jailEnabled 从已有的 .local 文件里读 enabled，供界面显示"当前是否真的启用"。
func jailEnabled(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "enabled") {
			if i := strings.Index(line, "="); i >= 0 {
				return strings.TrimSpace(line[i+1:]) == "true"
			}
		}
	}
	return false
}

func (s *Server) handleF2BStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	writeJSON(w, http.StatusOK, s.f2bStatusView())
}

type f2bJailReq struct {
	Name     string  `json:"name"`
	Enabled  bool    `json:"enabled"`
	Filter   *string `json:"filter"`
	LogPath  *string `json:"logpath"`
	MaxRetry *int    `json:"maxretry"`
	FindTime *int    `json:"findtime"`
	BanTime  *int    `json:"bantime"`
	Port     *string `json:"port"`
	Action   *string `json:"action"`
	IgnoreIP *string `json:"ignoreip"`
	// Shadow 是影子期：banaction=dummy，只记录不真封（上线前观察 24h 用）。
	Shadow  bool `json:"shadow"`
	DryRun  bool `json:"dry_run"`
	Confirm bool `json:"confirm"`
}

func (s *Server) handleF2BJail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req f2bJailReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 32<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	base, ok := f2b.Templates()[strings.TrimSpace(req.Name)]
	if !ok {
		writeErr(w, http.StatusBadRequest, "未知的 jail 模板: "+req.Name)
		return
	}
	p := base
	p.Enabled = req.Enabled
	if req.Filter != nil {
		p.Filter = strings.TrimSpace(*req.Filter)
	}
	if req.LogPath != nil {
		p.LogPath = strings.TrimSpace(*req.LogPath)
	}
	if req.MaxRetry != nil {
		p.MaxRetry = *req.MaxRetry
	}
	if req.FindTime != nil {
		p.FindTime = *req.FindTime
	}
	if req.BanTime != nil {
		p.BanTime = *req.BanTime
	}
	if req.Port != nil {
		p.Port = strings.TrimSpace(*req.Port)
	}
	if req.Action != nil {
		p.Action = strings.TrimSpace(*req.Action)
	}
	if req.IgnoreIP != nil {
		p.IgnoreIP = strings.TrimSpace(*req.IgnoreIP)
	}
	if req.Shadow {
		// 影子期只记录不封：fail2ban 的 dummy action 会把命中写进日志但不落防火墙规则。
		p.Action = "dummy"
	}

	if req.DryRun {
		res, err := f2b.Apply(p, f2b.ApplyOptions{
			FilterDir: s.Cfg.F2B.FilterDir, JailDir: s.Cfg.F2B.JailDir, DryRun: true,
		})
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		// 预览同时给出"在真实日志上回放能命中几条"：命中 0 的规则上线只会白跑。
		out := map[string]any{"ok": true, "dry_run": true, "result": res}
		if dr, derr := s.dryRunJail(p); derr != nil {
			out["regex_error"] = derr.Error()
		} else {
			out["regex"] = dr
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	if !req.Confirm {
		writeErr(w, http.StatusBadRequest, "启用/停用 jail 会改 /etc/fail2ban 并重载服务，需要 confirm=true")
		return
	}
	if !s.Cfg.F2B.Enabled {
		writeErr(w, http.StatusBadRequest, "f2b.enabled=false：先启用 fail2ban 集成")
		return
	}
	if !f2b.Available() {
		writeErr(w, http.StatusBadRequest, "未找到 fail2ban-client（先安装 fail2ban）")
		return
	}
	if p.Enabled {
		// 启用前的硬闸门：在最近一段真实日志上回放，命中 0 条说明规则与日志格式
		// 根本不匹配（或日志路径写错），上线只会白跑，直接拒绝。
		dr, err := s.dryRunJail(p)
		if err != nil {
			s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "f2b.jail.update", Target: p.Name, Result: "error",
				Detail: map[string]any{"enabled": true, "stage": "dryrun", "error": err.Error()}})
			writeErr(w, http.StatusBadRequest,
				"启用前回放失败，拒绝启用（确认日志存在且 fail2ban-regex 能读）："+err.Error())
			return
		}
		if dr.Matched == 0 {
			s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "f2b.jail.update", Target: p.Name, Result: "error",
				Detail: map[string]any{"enabled": true, "stage": "dryrun", "matched": 0, "missed": dr.Missed}})
			writeErr(w, http.StatusBadRequest,
				"启用前回放命中 0 条：规则与日志格式不匹配（或最近没有该行为），拒绝启用；确认后重试")
			return
		}
	}

	res, err := f2b.Apply(p, f2b.ApplyOptions{
		FilterDir: s.Cfg.F2B.FilterDir, JailDir: s.Cfg.F2B.JailDir, Reload: true,
		Now: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "f2b.jail.update", Target: p.Name, Result: "error",
			Detail: map[string]any{"enabled": p.Enabled, "error": err.Error()}})
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "f2b.jail.update", Target: p.Name, Result: "ok",
		Detail: map[string]any{
			"enabled": p.Enabled, "jail": res.JailPath, "filter": res.FilterPath,
			"tested": res.Tested, "reloaded": res.Reloaded,
			"banaction": p.Action, "ignoreip": p.IgnoreIP, "shadow": req.Shadow,
		}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

// dryRunJail 用 fail2ban-regex 在日志末尾回放规则，统计命中条数。
//
// 自建 filter 在预览阶段还没落到 filter.d，先写临时文件再回放；
// 发行版自带 filter 直接用 filter.d 里的文件。
func (s *Server) dryRunJail(p f2b.Params) (f2b.DryRunResult, error) {
	arg := filepath.Join(s.Cfg.F2B.FilterDir, p.Filter+".conf")
	cleanup := func() {}
	if text, ok := f2b.Filters()[p.Filter]; ok {
		tmp, err := os.CreateTemp("", "secops-f2b-filter-*.conf")
		if err != nil {
			return f2b.DryRunResult{}, err
		}
		arg = tmp.Name()
		if _, err := tmp.WriteString(text); err != nil {
			tmp.Close()
			os.Remove(arg)
			return f2b.DryRunResult{}, err
		}
		tmp.Close()
		cleanup = func() { os.Remove(arg) }
	}
	defer cleanup()
	return f2b.DryRunTail(p.LogPath, arg, 0)
}

type f2bUnbanReq struct {
	Jail    string `json:"jail"`
	IP      string `json:"ip"`
	Confirm bool   `json:"confirm"`
}

// handleF2BUnban 解封单个 IP：立即改变防火墙状态，必须 confirm 并写审计。
func (s *Server) handleF2BUnban(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req f2bUnbanReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	jail := strings.TrimSpace(req.Jail)
	ip := strings.TrimSpace(req.IP)
	if !req.Confirm {
		writeErr(w, http.StatusBadRequest, "解封会立即改变防火墙状态，需要 confirm=true")
		return
	}
	if !f2b.Available() {
		writeErr(w, http.StatusBadRequest, "未找到 fail2ban-client（先安装 fail2ban）")
		return
	}
	out, err := f2b.Unban(jail, ip)
	result := "ok"
	detail := map[string]any{"jail": jail}
	if err != nil {
		result = "error"
		detail["error"] = err.Error()
	}
	s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "f2b.unban", Target: ip, Result: result, Detail: detail})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "jail": jail, "ip": ip, "output": strings.TrimSpace(out)})
}

// ---------- 一键安装 ----------
type f2bInstallReq struct {
	Confirm bool   `json:"confirm"`
	DryRun  bool   `json:"dry_run"`
	Distro  string `json:"distro"`
}

// f2bInstallPlan 生成安装计划：请求体指定发行版时按它来（便于排障/演练），否则读 os-release。
func f2bInstallPlan(override string) (f2b.InstallPlan, error) {
	if strings.TrimSpace(override) != "" {
		return f2b.PlanInstallByID(override)
	}
	info, err := f2b.DetectDistro()
	if err != nil {
		return f2b.InstallPlan{}, err
	}
	return f2b.PlanInstall(info)
}

func (s *Server) handleF2BInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req f2bInstallReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	if req.DryRun {
		plan, err := f2bInstallPlan(req.Distro)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res := f2b.Install(plan, f2b.InstallOptions{DryRun: true, FilterDir: s.Cfg.F2B.FilterDir})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "dry_run": true, "result": res})
		return
	}
	if !req.Confirm {
		writeErr(w, http.StatusBadRequest, "安装 fail2ban 会用系统包管理器装包并启动服务，需要 confirm=true")
		return
	}
	// 已装就短路：重复跑包管理器既慢又会和 unattended-upgrades 抢锁。
	if f2b.Available() {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "already": true, "version": f2b.ClientVersion(),
			"service_active": f2b.ServiceActive(),
			"hint":           "fail2ban 已安装；如需修复安装，请在系统里重装或先卸载",
		})
		return
	}
	reg := s.jobReg()
	if j, ok := reg.running(f2bInstallJobKind); ok {
		writeErr(w, http.StatusConflict, "已有安装任务在进行（"+j.ID+"），等它结束再来")
		return
	}
	job := reg.create(f2bInstallJobKind)

	actor := remoteActor(r)
	override := req.Distro
	filterDir := s.Cfg.F2B.FilterDir
	go func() {
		plan, err := f2bInstallPlan(override)
		if err != nil {
			s.Log.Append(audit.Entry{Actor: actor, Action: "f2b.install", Target: "plan", Result: "error",
				Detail: map[string]any{"error": err.Error()}})
			reg.finish(job.ID, nil, err)
			return
		}
		res := f2b.Install(plan, f2b.InstallOptions{FilterDir: filterDir})
		detail := map[string]any{
			"family": plan.Family, "distro": plan.Distro.ID, "version": res.Version,
			"available": res.Available, "service_active": res.ServiceActive,
			"config_tested": res.ConfigTested, "base_filter_present": res.BaseFilterPresent,
			"f2b_nft_tables": res.NftTables,
		}
		result := "ok"
		if res.Error != "" {
			result = "error"
			detail["error"] = res.Error
		}
		s.Log.Append(audit.Entry{Actor: actor, Action: "f2b.install", Target: plan.Family, Result: result, Detail: detail})
		if res.Error != "" {
			reg.finish(job.ID, res, errors.New(res.Error))
			return
		}
		reg.finish(job.ID, res, nil)
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok": true, "job": job,
		"hint": "安装在后台执行（下载安装包可能几分钟）；轮询 /api/v1/f2b/install/status?id=" + job.ID,
	})
}

func (s *Server) handleF2BInstallStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		recent := s.jobReg().listKind(f2bInstallJobKind, 1)
		if len(recent) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"job": nil})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"job": recent[0]})
		return
	}
	j, ok := s.jobReg().get(id)
	if !ok || j.Kind != f2bInstallJobKind {
		writeErr(w, http.StatusNotFound, "没有这个安装任务: "+id)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": j})
}
