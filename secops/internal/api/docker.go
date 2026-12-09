// docker.go：docker 网络治理（重建后清理失效网桥 / 纳入新网桥）。
//
// 与建议闭环同源：只改机器增量 overlay.json，人的 fw.json 一个字节都不动；
// 任何一次变更都走 policy.Apply，因此仍然受 60s 确认窗口保护。
package api

import (
	"encoding/json"
	"net/http"

	"secops/internal/docker"
	"secops/internal/policy"
	"secops/internal/suggest"
)

type dockerActReq struct {
	Ifaces []string `json:"ifaces,omitempty"`
}

// handleDockerView 只读对照：策略里的网桥 vs 主机上真实存在的网桥。
func (s *Server) handleDockerView(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	spec, err := policy.LoadMerged(s.specPath(), s.overlayPath())
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读取策略失败: "+err.Error())
		return
	}
	info := docker.Detect()
	v := suggest.ViewIface(spec, info)
	writeJSON(w, http.StatusOK, map[string]any{
		"view":            v,
		"auto_add_ifaces": s.Cfg.Suggest.AutoAddIfaces,
		"scan_seconds":    s.Cfg.Suggest.ScanSeconds,
	})
}

// handleDockerPrune 一次性移除所有"策略里还在、主机上已不存在"的 docker 网桥。
//
// 为什么批量：每次 apply 都会开一个 60s 确认窗口，逐条点会互相阻塞（第二个 apply 会被
// "存在未确认变更"拒绝）。批量一次成型，窗口只开一次。
func (s *Server) handleDockerPrune(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	spec, err := policy.LoadMerged(s.specPath(), s.overlayPath())
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读取策略失败: "+err.Error())
		return
	}
	info := docker.Detect()
	if !info.Reachable {
		writeErr(w, http.StatusBadRequest, "docker 不可达（无法确认网桥是否真的消失），拒绝清理")
		return
	}
	stale := suggest.PruneStale(spec, info)
	// 可选：只清理请求里点名的那几个（不传就是"全部失效的"）
	var req dockerActReq
	_ = json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(&req)
	if len(req.Ifaces) > 0 {
		// 点名清理时以请求为准（"是否真的失效"由 PruneIfaces → CanDrop 再复核一次）
		stale = req.Ifaces
	}
	if len(stale) == 0 {
		writeErr(w, http.StatusBadRequest, "没有失效网桥可清理")
		return
	}

	res, ov, err := suggest.PruneIfaces(s.Cfg, s.Paths, s.Log, stale, "web")
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	s.markSuggestionDecisions(stale, func(id string) string { return suggestIfaceID("stale_iface", id) })
	writeJSON(w, http.StatusOK, map[string]any{"removed": stale, "applied": res.Fw.Applied,
		"pending": res.Pending, "overlay": ov})
}

// handleDockerAttach 一次性把主机上存在、但策略里没写的 docker 网桥纳入 forward 治理。
func (s *Server) handleDockerAttach(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	spec, err := policy.LoadMerged(s.specPath(), s.overlayPath())
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读取策略失败: "+err.Error())
		return
	}
	info := docker.Detect()
	if !info.Reachable {
		writeErr(w, http.StatusBadRequest, "docker 不可达，无法确认网桥列表")
		return
	}
	v := suggest.ViewIface(spec, info)
	add := v.Missing
	var req dockerActReq
	_ = json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(&req)
	if len(req.Ifaces) > 0 {
		// 点名纳入时以请求为准（自动发现受 netns/权限影响，不能作为唯一依据）
		add = req.Ifaces
	}
	if len(add) == 0 {
		writeErr(w, http.StatusBadRequest, "没有需要纳入的新网桥")
		return
	}

	res, ov, err := suggest.AttachIfaces(s.Cfg, s.Paths, s.Log, add, "web")
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	s.markSuggestionDecisions(add, func(id string) string { return suggestIfaceID("new_iface", id) })
	writeJSON(w, http.StatusOK, map[string]any{"added": add, "applied": res.Fw.Applied,
		"pending": res.Pending, "overlay": ov})
}

// markSuggestionDecisions 把对应的 open 建议标成 accepted（不阻断主流程，失败只忽略）。
func (s *Server) markSuggestionDecisions(ifaces []string, idOf func(string) string) {
	store, err := suggest.LoadStore(suggest.Path(s.Paths.StateDir))
	if err != nil {
		return
	}
	for _, i := range ifaces {
		if store2, err := suggest.MarkDecision(store, idOf(i), suggest.StatusAccepted, ""); err == nil {
			store = store2
		}
	}
	_ = suggest.SaveStore(suggest.Path(s.Paths.StateDir), store)
}

func suggestIfaceID(kind, iface string) string { return suggest.ID(kind, iface) }
