package api

// AI 规则工厂的管理面入口：生成（异步任务）、列表/详情、approve、promote。
//
// 安全边界：
//   - 全部走 s.auth（unix socket + uid 白名单），不监听网络端口；
//   - 只允许读取 /var/log/ 下的绝对路径，单次总采样 ≤4 MiB（大文件取末尾）；
//   - 生成只落草案（pending），approve 才写 fail2ban（dummy 影子期），
//     promote 前再干跑复核，两次操作都必须显式 confirm；
//   - 不调用 secops fw apply，也不直接执行 nft。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"secops/internal/f2b"
	"secops/internal/llm"
	"secops/internal/rulefactory"
	"secops/internal/scansched"
)

const (
	aiDraftJobKind = "ai-draft"
	// aiLogSampleBudget 与 CLI 的 4 MiB 上限一致；多文件时按文件数均分。
	aiLogSampleBudget = 4 << 20
)

type aiDraftReq struct {
	// LogSources 是 /var/log/ 下的日志路径（可多选，合并聚类）。
	LogSources  []string `json:"log_sources"`
	Hint        string   `json:"hint"`
	MaxLines    int      `json:"max_lines"`
	TopClusters int      `json:"top_clusters"`
	// DryRunLog 为空时使用第一个日志源。
	DryRunLog string `json:"dry_run_log"`
	// SelectedClusters 是用户从预处理簇列表中勾选的簇；非空时跳过全量聚类，
	// 直接用选中簇构建样本发给 AI。格式与 PreprocessResult.Clusters 一致。
	SelectedClusters []rulefactory.Cluster `json:"selected_clusters,omitempty"`
}

// aiDraftItem 是列表页需要的轻量记录（不含 filter/jail/簇明细）。
type aiDraftItem struct {
	ID               string           `json:"id"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
	Status           string           `json:"status"`
	Actor            string           `json:"actor"`
	Name             string           `json:"name"`
	LogSource        string           `json:"log_source"`
	LogPath          string           `json:"log_path"`
	Provider         string           `json:"provider"`
	Model            string           `json:"model"`
	DurationMS       int64            `json:"duration_ms"`
	PromptTokens     int              `json:"prompt_tokens,omitempty"`
	CompletionTokens int              `json:"completion_tokens,omitempty"`
	TotalTokens      int              `json:"total_tokens,omitempty"`
	TotalLines       int              `json:"total_lines,omitempty"`
	SampleLines      int              `json:"sample_lines"`
	ClusterTotal     int              `json:"cluster_total,omitempty"`
	ClusterPicked    int              `json:"cluster_picked,omitempty"`
	Gate             rulefactory.Gate `json:"gate"`
	Error            string           `json:"error,omitempty"`
	Warnings         []string         `json:"warnings,omitempty"`
	ApprovedAt       *time.Time       `json:"approved_at,omitempty"`
	LiveAt           *time.Time       `json:"live_at,omitempty"`
	ShadowUntil      *time.Time       `json:"shadow_until,omitempty"`
	InstalledFilter  string           `json:"installed_filter,omitempty"`
	InstalledJail    string           `json:"installed_jail,omitempty"`
}

func aiDraftItemOf(r rulefactory.Record) aiDraftItem {
	return aiDraftItem{
		ID: r.ID, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, Status: r.Status, Actor: r.Actor,
		Name: r.Draft.Name, LogSource: r.Draft.LogSource, LogPath: r.Draft.LogPath,
		Provider: r.Provider, Model: r.Model, DurationMS: r.DurationMS,
		PromptTokens: r.PromptTokens, CompletionTokens: r.CompletionTokens, TotalTokens: r.TotalTokens,
		TotalLines: r.TotalLines, SampleLines: r.SampleLines,
		ClusterTotal: r.ClusterTotal, ClusterPicked: r.ClusterPicked,
		Gate: r.Gate, Error: r.Error, Warnings: r.Warnings,
		ApprovedAt: r.ApprovedAt, LiveAt: r.LiveAt, ShadowUntil: r.ShadowUntil,
		InstalledFilter: r.InstalledFilter, InstalledJail: r.InstalledJail,
	}
}

func (s *Server) handleAIDrafts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.getAIDrafts(w, r)
	case http.MethodPost:
		s.createAIDraft(w, r)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET/POST")
	}
}

func (s *Server) getAIDrafts(w http.ResponseWriter, r *http.Request) {
	if id := strings.TrimSpace(r.URL.Query().Get("id")); id != "" {
		rec, err := rulefactory.LoadRecord(s.Paths.StateDir, id)
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "record": rec})
		return
	}
	recs, corrupt, err := rulefactory.ListRecords(s.Paths.StateDir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取草案失败: "+err.Error())
		return
	}
	items := make([]aiDraftItem, 0, len(recs))
	for _, rec := range recs {
		items = append(items, aiDraftItemOf(rec))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "items": items, "corrupt": corrupt,
		"enabled": s.Cfg.AI.Enabled, "default_model": s.Cfg.AI.Model,
	})
}

func (s *Server) createAIDraft(w http.ResponseWriter, r *http.Request) {
	if !s.Cfg.AI.Enabled {
		writeErr(w, http.StatusBadRequest, "AI 规则工厂未启用：请在 config.json 设置 ai.enabled=true（默认关闭，避免把日志发往外部），保存后执行 sudo systemctl restart secopsd 加载新配置")
		return
	}
	var req aiDraftReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	if len(req.LogSources) == 0 {
		writeErr(w, http.StatusBadRequest, "请至少选择一个日志源")
		return
	}
	if len(req.LogSources) > 8 {
		writeErr(w, http.StatusBadRequest, "一次最多合并 8 个日志源")
		return
	}
	paths := make([]string, 0, len(req.LogSources))
	seen := map[string]bool{}
	for _, raw := range req.LogSources {
		p, err := validateAILogPath(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		writeErr(w, http.StatusBadRequest, "请至少选择一个日志源")
		return
	}
	// 干跑默认用第一个日志源：与 CLI 的 `--log` 语义一致。
	// 否则会退回模型写的 log_path（可能是空文件），导致"命中 0 条"误拒。
	dry := paths[0]
	if strings.TrimSpace(req.DryRunLog) != "" {
		p, err := validateAILogPath(req.DryRunLog)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "干跑日志: "+err.Error())
			return
		}
		dry = p
	}
	if req.MaxLines < 0 || req.MaxLines > rulefactory.MaxSampleLines {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("max_lines 必须在 0..%d", rulefactory.MaxSampleLines))
		return
	}
	if req.TopClusters < 0 || req.TopClusters > rulefactory.MaxTopClusters {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("top_clusters 必须在 0..%d", rulefactory.MaxTopClusters))
		return
	}
	hint := strings.TrimSpace(req.Hint)
	if len(hint) > 2000 {
		writeErr(w, http.StatusBadRequest, "提示最多 2000 字符")
		return
	}
	model := strings.TrimSpace(s.Cfg.AI.Model)
	if model == "" {
		writeErr(w, http.StatusBadRequest, "未配置默认模型：请在「AI 模型接入」里填写模型并保存")
		return
	}
	key, err := s.Cfg.AIKey()
	if err != nil {
		writeErr(w, http.StatusBadRequest, "缺少可用的 API Key: "+err.Error())
		return
	}
	timeout := time.Duration(s.Cfg.AI.TimeoutSeconds) * time.Second
	client, err := llm.NewClient(llm.Options{
		Protocol: s.Cfg.AI.Protocol, BaseURL: s.Cfg.AI.BaseURL, Endpoint: s.Cfg.AI.Endpoint,
		Model: model, Key: key, Timeout: timeout, MaxTokens: s.Cfg.AI.MaxTokens,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	reg := s.jobReg()
	if j, ok := reg.running(aiDraftJobKind); ok {
		writeErr(w, http.StatusConflict, "已有草案生成任务在进行（"+j.ID+"），等它结束再来")
		return
	}
	job := reg.create(aiDraftJobKind)
	actor := remoteActor(r)

	go func() {
		per := int64(aiLogSampleBudget / len(paths))
		if per < 64<<10 {
			per = 64 << 10
		}
		in := rulefactory.Input{Hint: hint, DryRunLogPath: dry, LogPath: paths[0], LogSource: filepath.Base(paths[0]), SelectedClusters: req.SelectedClusters}
		truncated := false
		for _, p := range paths {
			b, trunc, rerr := s.readAILog(p, per)
			if rerr != nil {
				reg.finish(job.ID, nil, rerr)
				return
			}
			truncated = truncated || trunc
			in.Sources = append(in.Sources, rulefactory.Source{Name: filepath.Base(p), Path: p, Log: b})
		}
		reg.setProgress(job.ID, "调用模型并干跑校验（可能需要几十秒）")
		rec, genErr := rulefactory.Generate(context.Background(), rulefactory.Options{
			Client: client, Audit: s.Log, StateDir: s.Paths.StateDir, Actor: actor,
			MaxLines: req.MaxLines, TopClusters: req.TopClusters,
			DryRun: s.aiDryRunFn(),
		}, in)
		// 大文件只取末尾采样：把事实写进记录，避免误以为模型看完了全部历史。
		if genErr == nil && truncated && rec.ID != "" {
			rec.Warnings = append(rec.Warnings, "日志超过采样上限，仅取每个文件末尾一部分；干跑仍在完整日志上执行")
			_ = rulefactory.SaveRecord(s.Paths.StateDir, rec)
		}
		reg.finish(job.ID, rec, genErr)
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok": true, "job": job,
		"hint": "生成在后台执行（模型调用 + fail2ban-regex 干跑）；轮询 /api/v1/ai/drafts/status?id=" + job.ID,
	})
}

// handleAIDraftStatus 返回异步生成任务状态；不带 id 时返回最近一个任务。
func (s *Server) handleAIDraftStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	reg := s.jobReg()
	if id == "" {
		recent := reg.listKind(aiDraftJobKind, 1)
		if len(recent) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": nil})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": recent[0]})
		return
	}
	j, ok := reg.get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "任务不存在（可能已重启）：请刷新列表查看落盘草案")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": j})
}

type aiDraftConfirmReq struct {
	ID      string `json:"id"`
	Confirm bool   `json:"confirm"`
}

func (s *Server) handleAIDraftApprove(w http.ResponseWriter, r *http.Request) {
	s.confirmAIDraft(w, r, "approve")
}

func (s *Server) handleAIDraftPromote(w http.ResponseWriter, r *http.Request) {
	s.confirmAIDraft(w, r, "promote")
}

// confirmAIDraft 是两次人工确认的统一入口：必须带 confirm=true。
func (s *Server) confirmAIDraft(w http.ResponseWriter, r *http.Request, action string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req aiDraftConfirmReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	if req.ID == "" {
		writeErr(w, http.StatusBadRequest, "缺少草案 ID")
		return
	}
	if !req.Confirm {
		writeErr(w, http.StatusBadRequest, "必须显式确认（confirm=true）：此操作会改动 fail2ban 配置（不会调用 fw apply）")
		return
	}
	actor := remoteActor(r)
	opt := rulefactory.Options{Audit: s.Log, StateDir: s.Paths.StateDir, Actor: actor}
	var rec rulefactory.Record
	var err error
	if action == "approve" {
		rec, err = rulefactory.Approve(s.Cfg, opt, req.ID, actor)
	} else {
		rec, err = rulefactory.Promote(s.Cfg, opt, req.ID, actor)
	}
	if err != nil {
		// 仍回传记录：前端要展示失败原因（如复核干跑命中 0 条）。
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": err.Error(), "record": rec})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "record": rec})
}

// validateAILogPath 只接受 /var/log/ 下的规范化绝对路径。
//
// 目标是 Linux，必须用 path（斜杠语义），不能用 filepath（Windows 上会把 /var/log 判成相对路径）。
func validateAILogPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", fmt.Errorf("日志路径不能为空")
	}
	if len(p) > 256 {
		return "", fmt.Errorf("日志路径过长（>256）")
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return "", fmt.Errorf("日志路径含控制字符")
	}
	if !path.IsAbs(p) {
		return "", fmt.Errorf("日志路径必须是绝对路径: %q", p)
	}
	if path.Clean(p) != p {
		return "", fmt.Errorf("日志路径必须规范化（不允许 .. 或重复斜杠）: %q", p)
	}
	if !strings.HasPrefix(p, "/var/log/") {
		return "", fmt.Errorf("日志路径必须位于 /var/log/ 下: %q", p)
	}
	return p, nil
}

// readAILog 读日志末尾（测试可注入）。
func (s *Server) readAILog(p string, max int64) ([]byte, bool, error) {
	if s.aiReadLog != nil {
		return s.aiReadLog(p, max)
	}
	return readLogTail(p, max)
}

// aiDryRunFn 返回干跑函数（测试可注入桩）。
func (s *Server) aiDryRunFn() func(string, string) (f2b.DryRunResult, error) {
	if s.aiDryRun != nil {
		return s.aiDryRun
	}
	return f2b.DryRun
}

// readLogTail 读取文件末尾最多 max 字节；返回是否发生了截断。
//
// 生产 access.log 动辄几百 MB，整读会拖垮内存；干跑仍由 fail2ban-regex 在完整文件上执行，
// 所以这里只截采样，不影响闸门的真实性。
func readLogTail(p string, max int64) ([]byte, bool, error) {
	st, err := os.Stat(p)
	if err != nil {
		return nil, false, fmt.Errorf("读取日志 %s 失败: %w", p, err)
	}
	if st.IsDir() {
		return nil, false, fmt.Errorf("%s 是目录", p)
	}
	if st.Size() <= max {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, false, fmt.Errorf("读取日志 %s 失败: %w", p, err)
		}
		return b, false, nil
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, false, fmt.Errorf("读取日志 %s 失败: %w", p, err)
	}
	defer f.Close()
	if _, err := f.Seek(st.Size()-max, io.SeekStart); err != nil {
		return nil, false, fmt.Errorf("定位日志 %s 末尾失败: %w", p, err)
	}
	b, err := io.ReadAll(io.LimitReader(f, max))
	if err != nil {
		return nil, false, fmt.Errorf("读取日志 %s 末尾失败: %w", p, err)
	}
	return b, true, nil
}

// handleAIDraftConfirm 处理 POST /api/v1/ai/drafts/confirm。
//
// 一步确认启用：pending → shadow（设置 ShadowUntil 倒计时），后台 Watch 到期后自动 promote。
func (s *Server) handleAIDraftConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 POST")
		return
	}
	var req struct {
		ID            string `json:"id"`
		ShadowMinutes int    `json:"shadow_minutes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	if req.ID == "" {
		writeErr(w, http.StatusBadRequest, "缺少草案 ID")
		return
	}
	if req.ShadowMinutes <= 0 {
		req.ShadowMinutes = s.Cfg.AI.ShadowMinutes
	}
	actor := remoteActor(r)
	opt := rulefactory.Options{
		Audit:    s.Log,
		StateDir: s.Paths.StateDir,
		Actor:    actor,
		DryRun:   s.aiDryRunFn(),
	}
	rec, err := rulefactory.Confirm(s.Cfg, opt, req.ID, actor, req.ShadowMinutes)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": err.Error(), "record": rec})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "record": rec})
}

// handleAIPreprocess 处理 POST /api/v1/ai/preprocess。
//
// 对指定日志文件执行预处理：读取全部日志行（不限状态码）做聚类采样返回簇列表，
// 逐簇标注是否被现有 fail2ban 规则覆盖（MatchedFilter），供前端标识并不可选。
func (s *Server) handleAIPreprocess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 POST")
		return
	}
	var req struct {
		LogPaths  []string `json:"log_paths"`
		FilterDir string   `json:"filter_dir"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	if len(req.LogPaths) == 0 {
		writeErr(w, http.StatusBadRequest, "缺少日志文件路径")
		return
	}
	for _, p := range req.LogPaths {
		if strings.TrimSpace(p) == "" {
			writeErr(w, http.StatusBadRequest, "日志路径不能为空")
			return
		}
	}
	if req.FilterDir == "" {
		req.FilterDir = s.Cfg.F2B.FilterDir
	}
	result, err := rulefactory.RunPreprocess(req.LogPaths, req.FilterDir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "预处理失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": result})
}

// handleAISchedule 处理 GET /api/v1/ai/schedule。
//
// 返回调度状态：是否启用、调度表达式、上次运行时间、下次运行时间、日志源数量。
func (s *Server) handleAISchedule(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET")
		return
	}
	resp := map[string]any{
		"enabled":     false,
		"daily_at":    s.Cfg.AI.DailyAt,
		"last_run":    "",
		"next_run":    "",
		"log_sources": len(s.Cfg.AI.LogSources),
	}
	spec, err := scansched.Parse(s.Cfg.AI.DailyAt)
	if err != nil {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp["enabled"] = true
	now := time.Now()
	resp["next_run"] = spec.Next(now, time.Local).Format(time.RFC3339)

	statePath := filepath.Join(s.Paths.StateDir, "ai-schedule-state.json")
	if b, err := os.ReadFile(statePath); err == nil && len(b) > 0 {
		var st struct {
			LastRun string `json:"last_run"`
		}
		if json.Unmarshal(b, &st) == nil {
			resp["last_run"] = st.LastRun
		}
	}
	writeJSON(w, http.StatusOK, resp)
}
