package rulefactory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/f2b"
	"secops/internal/llm"
)

// maxLogInputBytes 是采样日志上限，防止一次把大文件读进内存。
const maxLogInputBytes = 4 << 20

// Options 是一次生成/确认所需的依赖。Now/DryRun 可注入，便于单测与本地桩验证。
type Options struct {
	Client   *llm.Client
	Audit    *audit.Log
	StateDir string
	Actor    string
	Now      func() time.Time
	// DryRun 默认 f2b.DryRun（真实 fail2ban-regex）；测试可替换为桩。
	DryRun func(logPath, filterFile string) (f2b.DryRunResult, error)
	// MaxLines 是代表行总预算，0 = 200（上限 300）。
	MaxLines int
	// TopClusters 是取频次最高的前 N 簇，0 = 40（上限 100）。
	TopClusters int
}

// Input 是一次生成请求。
type Input struct {
	LogSource string
	LogPath   string
	Hint      string
	Log       []byte
	// Sources 是多日志源（非空时优先）；用于跨文件/跨来源合并聚类。
	Sources []Source
	// DryRunLogPath 是干跑用的真实日志；为空时回退 Draft.LogPath。
	DryRunLogPath string
	// SelectedClusters 是用户从预处理簇列表中勾选的簇（非空时优先）。
	// 此时跳过全量 BuildSample，直接用选中簇构建样本，保持用户选择的编号与代表行。
	SelectedClusters []Cluster
}

// sources 归一化成待聚类来源列表。
func (in Input) sources() []Source {
	if len(in.Sources) > 0 {
		out := make([]Source, 0, len(in.Sources))
		for _, s := range in.Sources {
			if strings.TrimSpace(s.Name) == "" && strings.TrimSpace(s.Path) == "" && len(s.Log) == 0 {
				continue
			}
			out = append(out, s)
		}
		return out
	}
	if strings.TrimSpace(in.LogSource) == "" && len(in.Log) == 0 {
		return nil
	}
	return []Source{{Name: in.LogSource, Path: in.LogPath, Log: in.Log}}
}

// totalLogBytes 返回所有来源的原始字节数，用于统一 4 MiB 上限。
func totalLogBytes(sources []Source) int {
	n := 0
	for _, s := range sources {
		n += len(s.Log)
	}
	return n
}

// RejectedError 表示草案被安全闸门拒绝（不是基础设施故障）。
type RejectedError struct{ Reason string }

func (e *RejectedError) Error() string { return e.Reason }

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

func (o Options) actor() string {
	if strings.TrimSpace(o.Actor) != "" {
		return o.Actor
	}
	return "cli"
}

func (o Options) dryRun() func(string, string) (f2b.DryRunResult, error) {
	if o.DryRun != nil {
		return o.DryRun
	}
	return f2b.DryRun
}

// Generate 采样 → 脱敏 → 调模型 → 严格解析 → 干跑 → 落盘（pending）。
//
// 任何一步失败都会落一条 rejected 记录并写审计；调用方据 RejectedError 区分
// "规则不安全"（退出码 3）与"模型/IO 故障"（退出码 1）。
func Generate(ctx context.Context, opt Options, in Input) (Record, error) {
	if opt.Client == nil {
		return Record{}, fmt.Errorf("模型客户端未初始化")
	}
	now := opt.now()
	rec := Record{
		ID:        NewID(now),
		CreatedAt: now,
		Actor:     opt.actor(),
		Provider:  opt.Client.EndpointHost(),
		Model:     opt.Client.Model(),
		DryRunLog: in.DryRunLogPath,
	}
	sources := in.sources()
	if len(sources) == 0 {
		rec.Status = StatusRejected
		rec.Error = "缺少日志来源（--log-source）"
		return rec, opt.reject(rec, &RejectedError{Reason: rec.Error})
	}
	if total := totalLogBytes(sources); total > maxLogInputBytes {
		rec.Status = StatusRejected
		rec.Error = fmt.Sprintf("采样日志超过 %d MiB，拒绝", maxLogInputBytes>>20)
		return rec, opt.reject(rec, &RejectedError{Reason: rec.Error})
	}
	// 用户在前端勾选了簇：直接用选中簇构建样本，跳过全量聚类。
	// 否则走默认的全量 BuildSample。
	var sample SampleResult
	if len(in.SelectedClusters) > 0 {
		sample = BuildSampleFromClusters(in.SelectedClusters)
	} else {
		sample = BuildSample(sources, SampleOptions{MaxLines: opt.MaxLines, TopClusters: opt.TopClusters})
	}
	if sample.TotalLines == 0 && sample.Text == "" {
		rec.Status = StatusRejected
		rec.Error = "采样日志为空（脱敏后无有效行）"
		return rec, opt.reject(rec, &RejectedError{Reason: rec.Error})
	}
	rec.TotalLines = sample.TotalLines
	rec.SampleLines = sample.UsedLines
	rec.ClusterTotal = sample.ClusterTotal
	rec.ClusterPicked = sample.PickedClusters
	rec.Clusters = sample.Summaries
	rec.SampleSHA256 = sha256Hex(sample.Text)
	rec.SampleText = sample.Text

	system, user := buildPrompt(in, sample)
	res, err := opt.Client.Complete(ctx, system, user)
	rec.DurationMS = res.Duration.Milliseconds()
	rec.PromptTokens = res.Usage.PromptTokens
	rec.CompletionTokens = res.Usage.CompletionTokens
	rec.TotalTokens = res.Usage.TotalTokens
	if err != nil {
		rec.Status = StatusRejected
		rec.Error = "模型调用失败: " + err.Error()
		opt.audit(rec, "error")
		_ = SaveRecord(opt.StateDir, rec)
		return rec, fmt.Errorf("模型调用失败: %w", err)
	}

	draft, err := Parse(res.Content)
	if err != nil {
		rec.Status = StatusRejected
		if res.Truncated {
			rec.Error = "草案被拒绝: " + err.Error() + "（模型输出因 max_tokens 不足被截断，请增大 ai.max_tokens）"
		} else {
			rec.Error = "草案被拒绝: " + err.Error()
		}
		return rec, opt.reject(rec, &RejectedError{Reason: rec.Error})
	}
	rec.Draft = draft
	rec.FilterText = RenderFilter(draft)
	rec.JailShadow, _ = RenderJail(draft, BanActionShadow, now)
	rec.JailLive, _ = RenderJail(draft, BanActionLive, now)
	rec.NFTPreview = RenderNFTPreview(draft)

	gateLog := in.DryRunLogPath
	if gateLog == "" {
		gateLog = draft.LogPath
	}
	rec.DryRunLog = gateLog
	gate, gateErr := runGate(opt, gateLog, rec.FilterText)
	rec.Gate = gate
	if gateErr != nil {
		rec.Status = StatusRejected
		rec.Error = "干跑闸门未通过: " + gateErr.Error()
		return rec, opt.reject(rec, &RejectedError{Reason: rec.Error})
	}
	if gate.Matched == 0 {
		rec.Status = StatusRejected
		rec.Error = "干跑命中 0 条：规则与日志格式不匹配，禁止上线"
		return rec, opt.reject(rec, &RejectedError{Reason: rec.Error})
	}

	rec.Status = StatusPending
	rec.Error = ""
	if err := SaveRecord(opt.StateDir, rec); err != nil {
		return rec, err
	}
	opt.audit(rec, "ok")
	return rec, nil
}

// Approve 是第一次人工确认：复核干跑后写入 fail2ban，但只进入 log-only 影子期。
//
// 必须由 CLI 的 --yes 触发；本函数不会自动被 daemon 或定时任务调用。
func Approve(cfg *config.Config, opt Options, id, actor string) (Record, error) {
	rec, err := LoadRecord(opt.StateDir, id)
	if err != nil {
		return rec, err
	}
	if rec.Status != StatusPending {
		return rec, fmt.Errorf("草案状态为 %s，只有 pending 才能 approve", rec.Status)
	}
	if err := recheckGate(opt, &rec, "ai.approve"); err != nil {
		return rec, err
	}
	if actor == "" {
		actor = opt.actor()
	}
	res, err := f2b.Apply(f2b.Params{
		Name: rec.Draft.Name, Filter: rec.Draft.Name, LogPath: rec.Draft.LogPath,
		MaxRetry: rec.Draft.Jail.MaxRetry, FindTime: rec.Draft.Jail.FindTime,
		BanTime: rec.Draft.Jail.BanTime, Port: rec.Draft.Jail.Port,
		Action: BanActionShadow, Backend: BanBackend, Enabled: true,
	}, f2b.ApplyOptions{
		FilterDir:  cfg.F2B.FilterDir,
		JailDir:    cfg.F2B.JailDir,
		FilterText: rec.FilterText,
		Reload:     false,
	})
	if err != nil {
		rec.Error = "写入 fail2ban 失败（已回滚）: " + err.Error()
		opt.auditNamed(rec, actor, "ai.approve", "error")
		_ = SaveRecord(opt.StateDir, rec)
		return rec, err
	}
	now := opt.now()
	rec.Status = StatusShadow
	rec.Actor = actor
	rec.ApprovedAt = &now
	rec.InstalledFilter = res.FilterPath
	rec.InstalledJail = res.JailPath
	rec.Error = ""
	if err := registerTemplate(opt.StateDir, rec); err != nil {
		rec.Warnings = append(rec.Warnings, "模板注册失败: "+err.Error())
	}
	if err := SaveRecord(opt.StateDir, rec); err != nil {
		return rec, err
	}
	opt.auditNamed(rec, actor, "ai.approve", "ok")
	return rec, nil
}

// Promote 是第二次人工确认：把影子期规则切到真正封禁（nftables-multiport）。
func Promote(cfg *config.Config, opt Options, id, actor string) (Record, error) {
	rec, err := LoadRecord(opt.StateDir, id)
	if err != nil {
		return rec, err
	}
	if rec.Status != StatusShadow {
		return rec, fmt.Errorf("草案状态为 %s，只有 shadow 才能 promote", rec.Status)
	}
	// promote 前必须再干跑一次：日志可能轮转/格式变化，也可能有人改过草案文件。
	if err := recheckGate(opt, &rec, "ai.promote"); err != nil {
		return rec, err
	}
	if actor == "" {
		actor = opt.actor()
	}
	res, err := f2b.Apply(f2b.Params{
		Name: rec.Draft.Name, Filter: rec.Draft.Name, LogPath: rec.Draft.LogPath,
		MaxRetry: rec.Draft.Jail.MaxRetry, FindTime: rec.Draft.Jail.FindTime,
		BanTime: rec.Draft.Jail.BanTime, Port: rec.Draft.Jail.Port,
		Action: BanActionLive, Backend: BanBackend, Enabled: true,
	}, f2b.ApplyOptions{
		FilterDir:  cfg.F2B.FilterDir,
		JailDir:    cfg.F2B.JailDir,
		FilterText: rec.FilterText,
		Reload:     true,
	})
	if err != nil {
		rec.Error = "切换到正式封禁失败（文件已回滚）: " + err.Error()
		opt.auditNamed(rec, actor, "ai.promote", "error")
		_ = SaveRecord(opt.StateDir, rec)
		return rec, err
	}
	now := opt.now()
	rec.Status = StatusLive
	rec.Actor = actor
	rec.LiveAt = &now
	rec.InstalledFilter = res.FilterPath
	rec.InstalledJail = res.JailPath
	rec.Error = ""
	rec.Warnings = append([]string(nil), res.Warnings...)
	if err := SaveRecord(opt.StateDir, rec); err != nil {
		return rec, err
	}
	opt.auditNamed(rec, actor, "ai.promote", "ok")
	return rec, nil
}

// Confirm 是合并了 approve 与 promote 的一步确认：用户在界面点"确认启用"即调用此函数。
//
// 行为：复核干跑后写入 fail2ban 影子期 jail（与 Approve 一致），并设置 ShadowUntil
// 倒计时。后台 Watch goroutine 会在 ShadowMinutes 到期后自动调用 Promote 转为正式封禁。
// 用户无需再操作第二次。
func Confirm(cfg *config.Config, opt Options, id, actor string, shadowMinutes int) (Record, error) {
	rec, err := LoadRecord(opt.StateDir, id)
	if err != nil {
		return rec, err
	}
	if rec.Status != StatusPending {
		return rec, fmt.Errorf("草案状态为 %s，只有 pending 才能 confirm", rec.Status)
	}
	if err := recheckGate(opt, &rec, "ai.confirm"); err != nil {
		return rec, err
	}
	if actor == "" {
		actor = opt.actor()
	}
	res, err := f2b.Apply(f2b.Params{
		Name: rec.Draft.Name, Filter: rec.Draft.Name, LogPath: rec.Draft.LogPath,
		MaxRetry: rec.Draft.Jail.MaxRetry, FindTime: rec.Draft.Jail.FindTime,
		BanTime: rec.Draft.Jail.BanTime, Port: rec.Draft.Jail.Port,
		Action: BanActionShadow, Backend: BanBackend, Enabled: true,
	}, f2b.ApplyOptions{
		FilterDir:  cfg.F2B.FilterDir,
		JailDir:    cfg.F2B.JailDir,
		FilterText: rec.FilterText,
		Reload:     false,
	})
	if err != nil {
		rec.Error = "写入 fail2ban 失败（已回滚）: " + err.Error()
		opt.auditNamed(rec, actor, "ai.confirm", "error")
		_ = SaveRecord(opt.StateDir, rec)
		return rec, err
	}
	now := opt.now()
	shadowEnd := now.Add(time.Duration(shadowMinutes) * time.Minute)
	rec.Status = StatusShadow
	rec.Actor = actor
	rec.ApprovedAt = &now
	rec.ShadowUntil = &shadowEnd
	rec.InstalledFilter = res.FilterPath
	rec.InstalledJail = res.JailPath
	rec.Error = ""
	if err := registerTemplate(opt.StateDir, rec); err != nil {
		rec.Warnings = append(rec.Warnings, "模板注册失败: "+err.Error())
	}
	if err := SaveRecord(opt.StateDir, rec); err != nil {
		return rec, err
	}
	opt.auditNamed(rec, actor, "ai.confirm", "ok")
	return rec, nil
}

func recheckGate(opt Options, rec *Record, action string) error {
	if rec.DryRunLog == "" {
		return fmt.Errorf("草案缺少干跑日志路径，拒绝在没有复核的情况下写入 fail2ban")
	}
	if _, err := os.Stat(rec.DryRunLog); err != nil {
		return fmt.Errorf("干跑日志 %s 不可用（%v），拒绝写入；请重新生成草案", rec.DryRunLog, err)
	}
	gate, err := runGate(opt, rec.DryRunLog, rec.FilterText)
	rec.Gate = gate
	if err != nil {
		rec.Status = StatusRejected
		rec.Error = "复核干跑失败: " + err.Error()
		opt.auditNamed(*rec, opt.actor(), action, "rejected")
		_ = SaveRecord(opt.StateDir, *rec)
		return fmt.Errorf("%s", rec.Error)
	}
	if gate.Matched == 0 {
		rec.Status = StatusRejected
		rec.Error = "复核干跑命中 0 条，拒绝写入"
		opt.auditNamed(*rec, opt.actor(), action, "rejected")
		_ = SaveRecord(opt.StateDir, *rec)
		return fmt.Errorf("%s", rec.Error)
	}
	return nil
}

func runGate(opt Options, logPath, filterText string) (Gate, error) {
	g := Gate{Name: "fail2ban-regex"}
	tmp, err := os.CreateTemp("", "secops-ai-filter-*.conf")
	if err != nil {
		g.Error = err.Error()
		return g, err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(filterText); err != nil {
		tmp.Close()
		g.Error = err.Error()
		return g, err
	}
	if err := tmp.Close(); err != nil {
		g.Error = err.Error()
		return g, err
	}
	res, err := opt.dryRun()(logPath, name)
	g.Matched = res.Matched
	g.Missed = res.Missed
	if err != nil {
		g.Error = err.Error()
		return g, err
	}
	g.Passed = g.Matched > 0
	return g, nil
}

func (o Options) reject(rec Record, err error) error {
	_ = SaveRecord(o.StateDir, rec)
	o.audit(rec, "rejected")
	return err
}

func (o Options) audit(rec Record, result string) {
	o.auditNamed(rec, rec.Actor, "ai.draft", result)
}

func (o Options) auditNamed(rec Record, actor, action, result string) {
	if o.Audit == nil {
		return
	}
	detail := map[string]any{
		"name":            rec.Draft.Name,
		"kind":            rec.Draft.Kind,
		"provider":        rec.Provider,
		"model":           rec.Model,
		"duration_ms":     rec.DurationMS,
		"total_lines":     rec.TotalLines,
		"sample_lines":    rec.SampleLines,
		"clusters":        rec.ClusterTotal,
		"clusters_picked": rec.ClusterPicked,
		"sample_sha256":   rec.SampleSHA256,
		"gate_matched":    rec.Gate.Matched,
		"gate_missed":     rec.Gate.Missed,
		"status":          rec.Status,
	}
	if rec.Error != "" {
		detail["error"] = truncateText(rec.Error, 500)
	}
	_, _ = o.Audit.Append(audit.Entry{
		Actor:  actor,
		Action: action,
		Target: "ai-draft:" + rec.ID,
		Result: result,
		Detail: detail,
	})
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func truncateText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// registerTemplate 把 AI 草案注册为自定义模板，使其出现在模板列表中。
// 规则已写入 fail2ban，注册失败不阻断主流程，调用方应将错误记入警告。
func registerTemplate(stateDir string, rec Record) error {
	ct := f2b.CustomTemplate{
		Params: f2b.Params{
			Name:     rec.Draft.Name,
			Filter:   rec.Draft.Name,
			LogPath:  rec.Draft.LogPath,
			MaxRetry: rec.Draft.Jail.MaxRetry,
			FindTime: rec.Draft.Jail.FindTime,
			BanTime:  rec.Draft.Jail.BanTime,
			Port:     rec.Draft.Jail.Port,
			Action:   BanActionLive,
			Backend:  BanBackend,
			Enabled:  true,
			Desc:     truncateText(rec.Draft.Rationale, 200),
		},
		FilterText: rec.FilterText,
	}
	store, err := f2b.LoadTemplateStore(stateDir)
	if err != nil {
		return err
	}
	store.UpsertCustom(ct)
	return store.Save(stateDir)
}
