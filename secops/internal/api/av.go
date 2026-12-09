// av.go：管理台的病毒扫描与隔离区入口。
//
// 边界：
//   - 手动扫描是异步任务：一次全盘扫描可能跑很久，HTTP 请求只负责"启动 + 返回任务号"，
//     前端轮询 /api/v1/av/scan/status。
//   - 扫描/隔离沿用 internal/av 的既有语义：系统路径强制降级为隔离、payload 0000、
//     命中与汇总写哈希链审计；Web 不自己执行 clamscan 参数拼接。
//   - 隔离区还原/清空必须带显式确认字段，防止一次误点就把恶意样本放回原路径。

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"secops/internal/audit"
	"secops/internal/av"
)

const avScanJobKind = "av.scan"

type avStatusView struct {
	Enabled         bool         `json:"enabled"`
	Engine          string       `json:"engine,omitempty"`
	EngineAvailable bool         `json:"engine_available"`
	EngineError     string       `json:"engine_error,omitempty"`
	Action          string       `json:"action"`
	QuarantineDir   string       `json:"quarantine_dir"`
	QuarantineCount int          `json:"quarantine_count"`
	ScanState       av.ScanState `json:"scan_state"`
	ScanStateError  string       `json:"scan_state_error,omitempty"`
	Running         *jobState    `json:"running,omitempty"`
	Recent          []jobState   `json:"recent,omitempty"`
}

func (s *Server) avStatusView() avStatusView {
	v := avStatusView{
		Enabled:       s.Cfg.AV.Enabled,
		Action:        s.Cfg.AV.Action,
		QuarantineDir: s.Paths.QuarDir,
	}
	if eng, err := av.Detect(); err == nil {
		v.Engine = eng.String()
		v.EngineAvailable = true
	} else {
		v.EngineError = err.Error()
	}
	if st, err := av.LoadScanState(av.ScanStatePath(s.Paths.StateDir)); err == nil {
		v.ScanState = st
	} else {
		v.ScanStateError = err.Error()
	}
	if items, err := (av.Quarantine{Dir: s.Paths.QuarDir}).List(); err == nil {
		v.QuarantineCount = len(items)
	}
	if j, ok := s.jobReg().running(avScanJobKind); ok {
		v.Running = &j
	}
	v.Recent = s.jobReg().listKind(avScanJobKind, 5)
	return v
}

func (s *Server) handleAVStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	writeJSON(w, http.StatusOK, s.avStatusView())
}

type avScanReq struct {
	Path   string `json:"path"`
	Action string `json:"action"`
	DryRun bool   `json:"dry_run"`
}

func (s *Server) handleAVScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req avScanReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	p, err := cleanAbsPath(req.Path, "扫描路径")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if withinDir(p, s.Paths.QuarDir) {
		writeErr(w, http.StatusBadRequest, "不能扫描隔离区本身（会重复隔离已隔离的样本）")
		return
	}
	fi, err := os.Stat(p)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "扫描路径不可访问: "+err.Error())
		return
	}
	if !fi.Mode().IsRegular() && !fi.IsDir() {
		writeErr(w, http.StatusBadRequest, "扫描路径必须是普通文件或目录")
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = s.Cfg.AV.Action
	}
	switch action {
	case "quarantine", "delete", "alert":
	default:
		writeErr(w, http.StatusBadRequest, "处置动作必须是 quarantine|delete|alert")
		return
	}

	reg := s.jobReg()
	if j, ok := reg.running(avScanJobKind); ok {
		writeErr(w, http.StatusConflict, "已有扫描在进行（"+j.ID+"），等它结束再来")
		return
	}
	job := reg.create(avScanJobKind)

	actor := remoteActor(r)
	excludes := append([]string{}, s.Cfg.AV.ExcludeDirs...)
	excludes = append(excludes, s.Paths.QuarDir)
	maxMB := s.Cfg.AV.MaxFileSizeMB
	dry := req.DryRun

	go func() {
		eng, derr := av.Detect()
		if derr != nil {
			s.Log.Append(audit.Entry{Actor: actor, Action: "av.scan", Target: "engine", Result: "error",
				Detail: map[string]any{"error": derr.Error(), "manual": true}})
			reg.finish(job.ID, nil, derr)
			return
		}
		q := av.Quarantine{Dir: s.Paths.QuarDir}
		rep, runErr := av.Execute(eng, av.ScanRequest{
			Mode: "path", Roots: []string{p}, ExcludeDirs: excludes,
			MaxFileSizeMB: maxMB, Action: action, DryRun: dry,
		}, q, s.Log, actor)
		av.LogScan(s.Log, actor, rep)
		if !dry && len(rep.Hits) > 0 {
			// 手动扫描和定时扫描一样要即时告警；告警失败只留审计，不改变扫描结论。
			_, _ = av.Alert(s.Cfg, s.Log, actor, rep.Mode, rep)
		}
		reg.finish(job.ID, rep, runErr)
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok": true, "job": job,
		"hint": "扫描在后台执行；轮询 /api/v1/av/scan/status?id=" + job.ID,
	})
}

func (s *Server) handleAVScanStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		recent := s.jobReg().listKind(avScanJobKind, 1)
		if len(recent) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"job": nil})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"job": recent[0]})
		return
	}
	j, ok := s.jobReg().get(id)
	if !ok || j.Kind != avScanJobKind {
		writeErr(w, http.StatusNotFound, "没有这个扫描任务: "+id)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": j})
}

type quarantineView struct {
	Dir      string       `json:"dir"`
	Total    int          `json:"total"`
	Findings []av.Finding `json:"findings"`
}

func (s *Server) handleQuarantine(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	items, err := (av.Quarantine{Dir: s.Paths.QuarDir}).List()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取隔离区失败: "+err.Error())
		return
	}
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt.After(items[j].CreatedAt) })
	const limit = 500
	total := len(items)
	if len(items) > limit {
		items = items[:limit]
	}
	writeJSON(w, http.StatusOK, quarantineView{Dir: s.Paths.QuarDir, Total: total, Findings: items})
}

type avQuarantineReq struct {
	ID      string `json:"id"`
	Force   bool   `json:"force"`
	Confirm string `json:"confirm"`
}

func (s *Server) handleQuarantineRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req avQuarantineReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	if err := validQuarantineID(req.ID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Force && req.Confirm != "RESTORE" {
		writeErr(w, http.StatusBadRequest, "覆盖已存在的目标文件需要 confirm=RESTORE")
		return
	}
	q := av.Quarantine{Dir: s.Paths.QuarDir}
	f, err := q.Restore(req.ID, req.Force)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "av.restore", Target: f.Path, Result: "ok",
		Detail: map[string]any{"id": f.ID, "force": req.Force}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "finding": f})
}

func (s *Server) handleQuarantinePurge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req avQuarantineReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	if err := validQuarantineID(req.ID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Confirm != "PURGE" {
		writeErr(w, http.StatusBadRequest, "永久删除不可恢复，需要 confirm=PURGE")
		return
	}
	q := av.Quarantine{Dir: s.Paths.QuarDir}
	if err := q.Purge(req.ID); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "av.purge", Target: req.ID, Result: "ok"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// validQuarantineID 只允许时间戳 + 短哈希这种格式，挡住 "../" 之类的路径穿越。
func validQuarantineID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("缺少隔离记录 id")
	}
	if len(id) > 64 {
		return fmt.Errorf("隔离记录 id 过长")
	}
	for _, c := range id {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return fmt.Errorf("隔离记录 id 含非法字符: %q", id)
	}
	return nil
}

// cleanAbsPath 校验一个 Linux 绝对路径：去空白、拒绝换行/空字节、规范化。
func cleanAbsPath(raw, what string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", fmt.Errorf("缺少%s", what)
	}
	if len(p) > 4096 {
		return "", fmt.Errorf("%s过长（>4096）", what)
	}
	if strings.ContainsAny(p, "\r\n\x00") {
		return "", fmt.Errorf("%s含换行或空字节", what)
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%s必须是绝对路径（以 / 开头）：%q", what, p)
	}
	return filepath.Clean(p), nil
}

func withinDir(p, dir string) bool {
	p, dir = filepath.Clean(p), filepath.Clean(dir)
	return p == dir || strings.HasPrefix(p, dir+string(filepath.Separator))
}
