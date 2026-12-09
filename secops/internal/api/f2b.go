// f2b.go：管理台的 fail2ban 入口。
//
// 只做两件事：读状态（jail 列表、各自封禁数）和"把内置模板落成一个 jail"。
// 落盘时先渲染 → 写 jail.d（自建 filter 同时写 filter.d）→ fail2ban-client -t 校验，
// 校验失败自动恢复原文件；Web 不直接调用 systemctl，也不改发行版自带的 filter。

package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/f2b"
)

type f2bTemplateView struct {
	f2b.Params
	CustomFilter   bool   `json:"custom_filter"`
	FilterPath     string `json:"filter_path"`
	FilterPresent  bool   `json:"filter_present"`
	JailPath       string `json:"jail_path"`
	JailPresent    bool   `json:"jail_present"`
	CurrentEnabled bool   `json:"current_enabled"`
	Active         bool   `json:"active"`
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
	} else {
		v.Error = "未找到 fail2ban-client（未安装 fail2ban）"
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
			Params:         p,
			CustomFilter:   custom,
			FilterPath:     filterPath,
			FilterPresent:  fileExists(filterPath),
			JailPath:       jailPath,
			JailPresent:    jailPresent,
			CurrentEnabled: jailPresent && jailEnabled(jailPath),
			Active:         active[name],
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
	DryRun   bool    `json:"dry_run"`
	Confirm  bool    `json:"confirm"`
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

	if req.DryRun {
		res, err := f2b.Apply(p, f2b.ApplyOptions{
			FilterDir: s.Cfg.F2B.FilterDir, JailDir: s.Cfg.F2B.JailDir, DryRun: true,
		})
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "dry_run": true, "result": res})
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
		}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}
