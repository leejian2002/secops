// reports.go 暴露"日报/周报/月报"的管理接口。
//
// 安全模型与其它写接口一致：
//   - 只在 unix socket 上、且 SO_PEERCRED uid 在白名单内（server.auth）；
//   - 改计划不是改内核：写 report-plan.json + 审计，不需要 60s 确认窗口；
//   - 立即发送是"外发动作"，前端必须二次确认，服务端照样记审计（actor=web）。

package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/report"
	"secops/internal/scanwatch"
)

func (s *Server) handleReports(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	writeJSON(w, http.StatusOK, report.BuildStatus(s.Cfg, s.Paths))
}

type reportPlanReq struct {
	Kind string `json:"kind"`
	// 全部用指针：区分"没传"和"传了 false/空"
	Enabled      *bool     `json:"enabled,omitempty"`
	At           *string   `json:"at,omitempty"`
	Recipients   *[]string `json:"recipients,omitempty"`
	Channels     *[]string `json:"channels,omitempty"`
	Subject      *string   `json:"subject,omitempty"`
	IncludeNames *bool     `json:"include_names,omitempty"`
}

func (s *Server) handleReportPlan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req reportPlanReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	k, err := report.ParseKind(req.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pp := report.PlanPath(s.Paths.StateDir)
	plan, err := report.Ensure(s.Cfg, pp)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	sc := plan.Get(k)
	if req.Enabled != nil {
		sc.Enabled = *req.Enabled
	}
	if req.At != nil {
		sc.At = strings.TrimSpace(*req.At)
	}
	if req.Recipients != nil {
		rc, err := report.ParseRecipients(strings.Join(*req.Recipients, ","))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		sc.Recipients = rc
	}
	if req.Channels != nil {
		sc.Channels = *req.Channels
	}
	if req.Subject != nil {
		sc.Subject = strings.TrimSpace(*req.Subject)
	}
	if req.IncludeNames != nil {
		sc.IncludeNames = *req.IncludeNames
	}
	if err := report.Validate(k, sc); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	plan.Set(k, sc)
	if err := report.Save(pp, plan); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存失败: "+err.Error())
		return
	}
	s.Log.Append(audit.Entry{
		Actor: "web", Action: "report.plan.update", Target: string(k), Result: "ok",
		Detail: map[string]any{
			"enabled": sc.Enabled, "at": sc.At, "recipients": len(sc.Recipients),
			"channels": sc.Channels, "include_names": sc.IncludeNames, "subject": sc.Subject,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"kind": k, "schedule": sc,
		"effective": report.EffectiveRecipients(s.Cfg, sc),
		"warnings":  report.Warnings(s.Cfg, k, sc),
		"plan":      plan,
	})
}

type reportRunReq struct {
	Kind   string `json:"kind"`
	DryRun bool   `json:"dry_run"`
	Force  bool   `json:"force"`
}

func (s *Server) handleReportRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req reportRunReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	k, err := report.ParseKind(req.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := report.Run(s.Cfg, s.Paths, s.Log, k, report.RunOptions{
		DryRun: req.DryRun, Force: req.Force, Trigger: "web", TriggerAt: time.Now(),
	}, scanwatch.LoadIgnoreIPSet(s.Paths.StateDir))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{
		"kind": res.Kind, "window": res.Window, "subject": res.Subject,
		"recipients": res.Recipients, "recipients_inherited": res.RecipientsInherited,
		"send": res.Send, "skipped": res.Skipped, "reason": res.SkipReason, "took": res.Took,
	}
	if req.DryRun {
		out["markdown"] = res.Markdown
		out["findings"] = res.Snapshot.Findings
	}
	writeJSON(w, http.StatusOK, out)
}

// handleReportArchive 返回一份已归档报告的原文（只允许归档目录内的 .md 基名）。
func (s *Server) handleReportArchive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	name := filepath.Base(strings.TrimSpace(r.URL.Query().Get("name")))
	if name == "." || name == "/" || !strings.HasSuffix(name, ".md") {
		writeErr(w, http.StatusBadRequest, "只允许读取归档目录内的 .md 文件")
		return
	}
	p := filepath.Join(report.ArchiveDir(s.Paths.Root), name)
	if !strings.HasPrefix(p, report.ArchiveDir(s.Paths.Root)+string(os.PathSeparator)) {
		writeErr(w, http.StatusBadRequest, "路径非法")
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		writeErr(w, http.StatusNotFound, "读取失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "markdown": string(b)})
}
