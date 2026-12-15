// av_realtime.go：管理台的实时监控开关与监控目录编辑。
//
// 边界与扫描计划一致：
//   - 只写数据目录的 runtime-settings.json（0600），绝不回写 /etc/secops/config.json；
//   - 开关/目录由 av.WatchRealtime 的 supervisor 每 2 秒比对一次并热启停 inotifywait，
//     不需要用户手工重启 secopsd；
//   - 目录必须是绝对路径且当下存在、可读（保存时就报具体原因，而不是静默不监控）；
//   - 依赖 inotify-tools 缺失时仍保存设置，但明确给安装引导。

package api

import (
	"encoding/json"
	"net/http"
	"os/exec"
	"strings"

	"secops/internal/audit"
	"secops/internal/av"
	"secops/internal/config"
)

type avRealtimeView struct {
	// Realtime 是 daemon 侧的真实运行态（是否运行、队列、命中、最近错误）。
	Realtime av.RealtimeStatus `json:"realtime"`
	// Enabled/Dirs 是用户配置（Dirs 为空表示回退到增量/全盘/基础扫描根）。
	Enabled       bool     `json:"enabled"`
	Dirs          []string `json:"dirs"`
	EffectiveDirs []string `json:"effective_dirs"`
	RuntimePath   string   `json:"runtime_path"`
	Warnings      []string `json:"warnings,omitempty"`
}

func (s *Server) avRealtimeView(warnings []string) avRealtimeView {
	st := av.RealtimeSnapshot(s.Cfg)
	if st.Dirs == nil {
		st.Dirs = []string{}
	}
	dirs := append([]string{}, s.Cfg.AV.RealtimeDirs...)
	if dirs == nil {
		dirs = []string{}
	}
	return avRealtimeView{
		Realtime:      st,
		Enabled:       s.Cfg.AV.RealtimeEnabled,
		Dirs:          dirs,
		EffectiveDirs: st.Dirs,
		RuntimePath:   config.RuntimeSettingsPath(s.Paths.StateDir),
		Warnings:      warnings,
	}
}

type avRealtimeReq struct {
	Enabled *bool     `json:"enabled"`
	Dirs    *[]string `json:"dirs"`
}

func (s *Server) handleAVRealtime(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.avRealtimeView(nil))
	case http.MethodPost:
		s.updateAVRealtime(w, r)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET/POST")
	}
}

func (s *Server) updateAVRealtime(w http.ResponseWriter, r *http.Request) {
	var req avRealtimeReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}

	// 显式提交的目录必须当下可用：不存在/不可读直接拒绝并把原因带回去，
	// 免得用户以为已经监控上了，实际 inotifywait 一个目录都没盯住。
	var dirs []string
	if req.Dirs != nil {
		v, err := cleanPathList(*req.Dirs, 32, "实时监控目录")
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if problems := av.ValidateRealtimeDirs(v); len(problems) > 0 {
			writeErr(w, http.StatusBadRequest, "监控目录不可用："+strings.Join(problems, "；"))
			return
		}
		dirs = v
	}
	enabled := s.Cfg.AV.RealtimeEnabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	// 与 av.realtimeDirs 同一条回退链：留空时用增量/全盘/基础扫描根。
	effDirs := s.Cfg.AV.RealtimeDirs
	if req.Dirs != nil {
		effDirs = dirs
	}
	if len(effDirs) == 0 {
		effDirs = firstList(s.Cfg.AV.IncrementalRoots, s.Cfg.AV.FullScanRoots, s.Cfg.AV.ScanRoots)
	}
	if enabled && len(effDirs) == 0 {
		writeErr(w, http.StatusBadRequest,
			"开启实时监控至少要有一个监控目录：填一个绝对路径（如 /var/www），或先在扫描计划里设置扫描根")
		return
	}
	var warnings []string
	if enabled {
		if _, err := exec.LookPath("inotifywait"); err != nil {
			warnings = append(warnings, "本机没有 inotifywait：Debian/Ubuntu 执行 apt install inotify-tools，"+
				"RHEL/CentOS/Fedora 执行 dnf install inotify-tools；装好后约 2 秒自动开始，无需重启 secopsd")
		}
		if problems := av.ValidateRealtimeDirs(effDirs); len(problems) > 0 {
			warnings = append(warnings, "以下目录当前不可用，不会被监控："+strings.Join(problems, "；"))
		}
	}

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	rt, err := config.LoadRuntimeSettings(s.Paths.StateDir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取运行期设置失败: "+err.Error())
		return
	}
	if req.Enabled != nil {
		rt.Realtime.Enabled = req.Enabled
	}
	if req.Dirs != nil {
		rt.Realtime.Dirs = &dirs
	}
	// 先落盘再改内存：保存失败时 daemon 侧仍是旧值，不会出现"界面改了、重启后又变回去"。
	if err := rt.Save(s.Paths.StateDir); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存运行期设置失败: "+err.Error())
		return
	}
	if req.Enabled != nil {
		s.Cfg.AV.RealtimeEnabled = enabled
	}
	if req.Dirs != nil {
		s.Cfg.AV.RealtimeDirs = dirs
	}
	s.Log.Append(audit.Entry{
		Actor: remoteActor(r), Action: "av.realtime.update", Target: "realtime", Result: "ok",
		Detail: map[string]any{"enabled": enabled, "dirs": effDirs, "configured_dirs": len(dirs)},
	})

	resp := map[string]any{"ok": true, "settings": s.avRealtimeView(warnings)}
	if enabled {
		resp["hint"] = "已保存：supervisor 每 2 秒比对一次配置，inotifywait 会自行启停，无需重启 secopsd"
	} else {
		resp["hint"] = "已关闭：监听的 inotifywait 进程会在 2 秒内被回收，定时全盘/增量扫描不受影响"
	}
	writeJSON(w, http.StatusOK, resp)
}
