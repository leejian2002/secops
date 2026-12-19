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
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/av"
)

const avScanJobKind = "av.scan"
const avInstallJobKind = "av.install"
const avLMDJobKind = "av.lmd.update"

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

	// Health 是"扫描前体检"：未安装 / clamd 未运行 / 可用，界面先展示再去点扫描。
	Health         av.EngineStatus          `json:"health"`
	Recommendation av.InstallRecommendation `json:"install_recommendation"`
	InstallRunning *jobState                `json:"install_running,omitempty"`
	InstallRecent  []jobState               `json:"install_recent,omitempty"`

	// Engines 是三把引擎的体检结果（ClamAV / YARA / LMD），实时监控状态一并带上。
	Engines  av.EngineInventory `json:"engines"`
	Realtime av.RealtimeStatus  `json:"realtime"`
	// RealtimeDirs 是用户在管理台配置的监控目录（空 = 回退增量/全盘/基础扫描根）。
	RealtimeDirs  []string   `json:"realtime_dirs_configured"`
	LMDJobRunning *jobState  `json:"lmd_running,omitempty"`
	LMDJobRecent  []jobState `json:"lmd_recent,omitempty"`
}

// avRecommendation 缓存 1 分钟：安装路径探测要跑 apt-cache/dnf，不必每次状态刷新都跑。
func (s *Server) avRecommendation() av.InstallRecommendation {
	s.avRecMu.Lock()
	defer s.avRecMu.Unlock()
	if s.avRecSet && time.Since(s.avRecAt) < time.Minute {
		return s.avRec
	}
	rec := av.RecommendInstall()
	s.avRec, s.avRecAt, s.avRecSet = rec, time.Now(), true
	return rec
}

func (s *Server) avStatusView() avStatusView {
	v := avStatusView{
		Enabled:       s.Cfg.AV.Enabled,
		Action:        s.Cfg.AV.Action,
		QuarantineDir: s.Paths.QuarDir,
	}
	v.Health = av.Status()
	if v.Health.State == av.StateNotInstalled {
		v.EngineError = v.Health.Message
	} else {
		v.EngineAvailable = true
		v.Engine = v.Health.Kind + "(" + v.Health.Bin + ")"
	}
	v.Recommendation = s.avRecommendation()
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
	if j, ok := s.jobReg().running(avInstallJobKind); ok {
		v.InstallRunning = &j
	}
	v.InstallRecent = s.jobReg().listKind(avInstallJobKind, 3)
	v.Engines = av.Inventory(s.Paths.StateDir, s.Cfg.AV.YaraRulesDirs)
	v.Realtime = av.RealtimeSnapshot(s.Cfg)
	v.RealtimeDirs = append([]string{}, s.Cfg.AV.RealtimeDirs...)
	if j, ok := s.jobReg().running(avLMDJobKind); ok {
		v.LMDJobRunning = &j
	}
	v.LMDJobRecent = s.jobReg().listKind(avLMDJobKind, 3)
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

	// 扫描前先体检：没装就直接说清楚，别让用户点下去再收一屏 clamd 报错。
	if st := av.Status(); st.State == av.StateNotInstalled {
		writeErr(w, http.StatusBadRequest, st.Message)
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
		// clamd 没跑就先尝试启动；起不来降级 clamscan，并把原因带进报告。
		eng, note, derr := av.SelectEngine(true, 30*time.Second)
		if derr != nil {
			s.Log.Append(audit.Entry{Actor: actor, Action: "av.scan", Target: "engine", Result: "error",
				Detail: map[string]any{"error": derr.Error(), "manual": true}})
			reg.finish(job.ID, nil, derr)
			return
		}
		q := av.Quarantine{Dir: s.Paths.QuarDir}
		// 第二个引擎：YARA（可用时）。不可用/关闭都会在 engine_note 里说明，不算失败。
		yr, ynote := av.ResolveYara(s.Cfg.AV.ScanYara, s.Paths.StateDir, s.Cfg.AV.YaraRulesDirs)
		rep, runErr := av.Execute(eng, av.ScanRequest{
			Mode: "path", Roots: []string{p}, ExcludeDirs: excludes,
			MaxFileSizeMB: maxMB, Action: action, DryRun: dry, Yara: yr,
		}, q, s.Log, actor)
		rep.EngineNote = combineNotes(note, ynote)
		av.LogScan(s.Log, actor, rep)
		// 手动扫描也留档执行历史，与调度扫描一致。
		_ = av.AppendHistory(av.HistoryPath(s.Paths.StateDir), rep)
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

// combineNotes 把 ClamAV 与 YARA 的降级说明拼成一条，空值跳过。
func combineNotes(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "；")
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

// ---------- ClamAV 一键安装 ----------

type avInstallReq struct {
	Confirm bool   `json:"confirm"`
	DryRun  bool   `json:"dry_run"`
	Distro  string `json:"distro"`
	Path    string `json:"path"` // auto|package|source
	Upgrade bool   `json:"upgrade"`
}

// avInstallDecision 复用 CLI 的判断口径，并允许请求显式覆盖（排练/排障用）。
func (s *Server) avInstallDecision(reqPath, override string) (av.InstallRecommendation, av.InstallPlan, error) {
	rec := s.avRecommendation()
	var plan av.InstallPlan
	var err error
	if strings.TrimSpace(override) != "" {
		plan, err = av.PlanInstallByID(override)
		if err != nil {
			return rec, plan, err
		}
		if d, derr := av.DetectDistro(); derr == nil && rec.Family == "" {
			rec.Family = d.Family
		}
		rec.Path = "package"
		rec.Reason = "按请求指定的发行版 " + override + " 使用包管理器"
	} else {
		d, derr := av.DetectDistro()
		if derr != nil {
			return rec, plan, fmt.Errorf("无法识别发行版：%v", derr)
		}
		plan, err = av.PlanInstall(d)
		if err != nil {
			return rec, plan, err
		}
	}
	switch p := strings.ToLower(strings.TrimSpace(reqPath)); p {
	case "", "auto":
	case "package":
		rec.Path = "package"
		rec.Reason = "按请求强制走包管理器"
	case "source":
		rec.Path = "source"
		rec.Reason = "按请求强制走源码构建"
		rec.Estimate = "源码构建：编译约 4 分钟 + 首次病毒库下载十几分钟"
	default:
		return rec, plan, fmt.Errorf("path 只能是 auto|package|source")
	}
	return rec, plan, nil
}

func (s *Server) handleAVInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req avInstallReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	rec, plan, err := s.avInstallDecision(req.Path, req.Distro)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.DryRun {
		res := av.Install(plan, av.InstallOptions{DryRun: true, FromSource: rec.Path == "source"})
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "dry_run": true, "recommendation": rec, "result": res,
		})
		return
	}
	if !req.Confirm {
		writeErr(w, http.StatusBadRequest, "安装 ClamAV 会装系统包/编译源码并下载病毒库，需要 confirm=true")
		return
	}
	// 已装好（版本达标）时不再重装：clamd 没跑属于"启动服务"而不是"装包"，
	// 重复装包只会白下载几百 MB 病毒库，还可能打断正在运行的 freshclam。
	if st := av.Status(); st.State != av.StateNotInstalled && rec.Path == "package" && !req.Upgrade {
		v, _ := av.ParseClamVersion(st.Version)
		if st.State == av.StateReady || v.IsRecommended() {
			hint := "ClamAV 已可用；如需换成源码版或升级，请显式选择源码构建/升级"
			if st.State == av.StateClamdDown {
				hint = "ClamAV 已安装且版本达标，只是 clamd 未运行：请调用 POST /api/v1/av/clamd/start（管理台「启动 clamd」）"
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true, "already": true, "engine": st.Kind, "version": st.Version,
				"database_ready": st.DatabaseReady, "state": st.State, "hint": hint,
			})
			return
		}
	}
	reg := s.jobReg()
	if j, ok := reg.running(avInstallJobKind); ok {
		writeErr(w, http.StatusConflict, "已有安装任务在进行（"+j.ID+"），等它结束再来")
		return
	}
	job := reg.create(avInstallJobKind)
	actor := remoteActor(r)

	go func() {
		opts := av.InstallOptions{
			FromSource:  rec.Path == "source",
			Upgrade:     req.Upgrade,
			WaitSeconds: 600,
			Progress: func(stage string) {
				reg.setProgress(job.ID, stage)
			},
		}
		res := av.Install(plan, opts)
		// 安装会改变版本与病毒库，清掉推荐缓存，下次状态刷新重新探测。
		s.avRecMu.Lock()
		s.avRecSet = false
		s.avRecMu.Unlock()

		detail := map[string]any{
			"family": rec.Family, "path": rec.Path, "reason": rec.Reason,
			"version": res.Version, "engine": res.Engine,
			"database_ready": res.DatabaseReady, "from_source": res.FromSource,
		}
		result := "ok"
		if res.Error != "" {
			result = "error"
			detail["error"] = res.Error
		}
		s.Log.Append(audit.Entry{Actor: actor, Action: "av.install", Target: rec.Family, Result: result, Detail: detail})
		if res.Error != "" {
			reg.finish(job.ID, res, fmt.Errorf("%s", res.Error))
			return
		}
		reg.finish(job.ID, res, nil)
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok": true, "job": job, "recommendation": rec,
		"hint": "安装在后台执行（源码构建约 4 分钟编译 + 病毒库下载；包安装视网速）；轮询 /api/v1/av/install/status?id=" + job.ID,
	})
}

// ---------- 「启动 clamd」 ----------

// avClamdReq 是「启动 clamd」请求体；启动会改系统服务状态，因此同样要求显式确认。
type avClamdReq struct {
	Confirm bool `json:"confirm"`
}

// handleAVClamdStart 起 clamd 并等 socket 就绪（起服务 + 等 socket + 复查）。
//
// 这是"已安装但 clamd 未运行"的主操作：重装几百 MB 的系统包既慢又可能打断
// 正在运行的 freshclam，正确做法是把服务拉起来再复查三态。
func (s *Server) handleAVClamdStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req avClamdReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	if !req.Confirm {
		writeErr(w, http.StatusBadRequest, "启动 clamd 会拉起系统服务，需要 confirm=true")
		return
	}
	if st := av.Status(); st.State == av.StateNotInstalled {
		writeErr(w, http.StatusBadRequest, "未安装 ClamAV，请先安装")
		return
	}
	st, note, err := av.StartClamd(25 * time.Second)
	actor := remoteActor(r)
	target := st.ClamdSocket
	if target == "" {
		target = "clamd"
	}
	detail := map[string]any{"state": st.State, "version": st.Version, "socket": st.ClamdSocket, "note": note}
	result := "ok"
	if err != nil || st.State != av.StateReady {
		result = "error"
		if err != nil {
			detail["error"] = err.Error()
		} else {
			detail["error"] = st.Message
		}
	}
	s.Log.Append(audit.Entry{Actor: actor, Action: "av.clamd.start", Target: target, Result: result, Detail: detail})
	if result != "ok" {
		msg := st.Message
		if err != nil {
			msg = err.Error()
		}
		writeErr(w, http.StatusBadGateway, "启动 clamd 失败："+msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "state": st.State, "health": st, "note": note,
	})
}

func (s *Server) handleAVInstallStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		recent := s.jobReg().listKind(avInstallJobKind, 1)
		if len(recent) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"job": nil})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"job": recent[0]})
		return
	}
	j, ok := s.jobReg().get(id)
	if !ok || j.Kind != avInstallJobKind {
		writeErr(w, http.StatusNotFound, "没有这个安装任务: "+id)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": j})
}

// ---------- LMD 签名更新 ----------

type avLMDReq struct {
	Confirm bool `json:"confirm"`
}

// handleAVLMDUpdate 更新 LMD 签名 → 链接进 ClamAV 病毒库 → 重载 clamd。
//
// 异步任务：maldet --update-sigs 可能会下载几十 MB，HTTP 只负责启动 + 返回任务号。
func (s *Server) handleAVLMDUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req avLMDReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	st := av.DetectLMD()
	if !st.Available {
		writeErr(w, http.StatusBadRequest, st.Message)
		return
	}
	if !req.Confirm {
		writeErr(w, http.StatusBadRequest, "更新 LMD 签名会联网下载特征库、写入 clamd 病毒库目录并重载 clamd，需要 confirm=true")
		return
	}
	reg := s.jobReg()
	if j, ok := reg.running(avLMDJobKind); ok {
		writeErr(w, http.StatusConflict, "已有 LMD 更新任务在进行（"+j.ID+"），等它结束再来")
		return
	}
	job := reg.create(avLMDJobKind)
	actor := remoteActor(r)
	go func() {
		reg.setProgress(job.ID, "maldet --update-sigs（下载特征库）")
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		res := av.UpdateLMD(cctx, 5*time.Minute)
		detail := map[string]any{
			"ok": res.OK, "error_kind": res.ErrorKind, "linked": res.Linked,
			"reloaded": res.Reloaded, "sig_files": res.SigFiles, "sig_entries": res.SigEntries,
			"duration_ms": res.DurationMS,
		}
		// 审计只留结论与原因，不写 maldet 原始输出（里面可能有镜像 URL）。
		if res.Error != "" {
			detail["error"] = res.Error
		}
		result := "ok"
		if !res.OK {
			result = "error"
		}
		s.Log.Append(audit.Entry{Actor: actor, Action: "av.lmd.update", Target: "lmd", Result: result, Detail: detail})
		if !res.OK {
			reg.finish(job.ID, res, fmt.Errorf("%s", res.Error))
			return
		}
		reg.finish(job.ID, res, nil)
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok": true, "job": job,
		"hint": "更新在后台执行（下载 → 链接 → 重载 clamd）；轮询 /api/v1/av/lmd/status?id=" + job.ID,
	})
}

func (s *Server) handleAVLMDStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		recent := s.jobReg().listKind(avLMDJobKind, 1)
		if len(recent) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"job": nil})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"job": recent[0]})
		return
	}
	j, ok := s.jobReg().get(id)
	if !ok || j.Kind != avLMDJobKind {
		writeErr(w, http.StatusNotFound, "没有这个 LMD 更新任务: "+id)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": j})
}

// avHistoryView 是扫描执行历史的返回结构。
type avHistoryView struct {
	Total int                   `json:"total"`
	Limit int                   `json:"limit"`
	Days  int                   `json:"days"`
	Items []av.ScanHistoryEntry `json:"items"`
}

// handleAVHistory 返回扫描执行历史（最新在前，最多返回上限条）。
func (s *Server) handleAVHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	h, err := av.LoadHistory(av.HistoryPath(s.Paths.StateDir))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取扫描历史失败: "+err.Error())
		return
	}
	// 返回最新在前，最多返回硬上限条，避免超大响应。
	items := make([]av.ScanHistoryEntry, 0, len(h.Entries))
	for i := len(h.Entries) - 1; i >= 0 && len(items) < 1000; i-- {
		items = append(items, h.Entries[i])
	}
	writeJSON(w, http.StatusOK, avHistoryView{
		Total: len(h.Entries),
		Limit: 1000,
		Days:  30,
		Items: items,
	})
}
