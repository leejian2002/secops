package rulefactory

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/llm"
	"secops/internal/scansched"
)

// scheduleState 记录上次调度运行时间，用于幂等去重。
type scheduleState struct {
	LastRun string `json:"last_run"` // RFC3339 时间戳
}

// shouldRun 判断当前是否应该触发调度。
//
// 逻辑：计算 spec 在 now 时刻的最近触发点 trigger；若 LastRun < trigger <= now，
// 说明这个触发点还没跑过，返回 true。state 文件不存在视为首次运行（LastRun 为空）。
func shouldRun(statePath string, spec scansched.Spec, now time.Time) bool {
	trigger := spec.Latest(now, time.Local)

	var st scheduleState
	b, err := os.ReadFile(statePath)
	if err == nil && len(b) > 0 {
		if err := json.Unmarshal(b, &st); err != nil {
			return false
		}
	}

	lastRun := time.Time{} // 零值 = 从未运行
	if st.LastRun != "" {
		var err error
		lastRun, err = time.Parse(time.RFC3339, st.LastRun)
		if err != nil {
			return false
		}
	}
	if lastRun.After(trigger) {
		return false
	}
	return !trigger.After(now)
}

// saveScheduleState 将 LastRun 写入 state 文件（0600，原子写入）。
func saveScheduleState(statePath string, lastRun time.Time) error {
	st := scheduleState{LastRun: lastRun.UTC().Format(time.RFC3339)}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.MkdirAll(filepath.Dir(statePath), 0o750); err != nil {
		return err
	}
	tmp := statePath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, statePath)
}

// Watch 启动 AI 规则工厂的定时调度。
//
// tickerInterval <= 0 时默认 30s。每个 tick 始终执行影子期到期自动 promote；
// 每日生成调度（RunDaily）仅当 cfg.AI.DailyAt 配置合法且到了触发点时才执行。
// 防重入：同一时刻只允许一个 RunDaily 在跑。stop 通道关闭时退出。
func Watch(cfg *config.Config, paths config.Paths, lg *audit.Log, llmClient *llm.Client, tickerInterval time.Duration, stop <-chan struct{}) {
	if tickerInterval <= 0 {
		tickerInterval = 30 * time.Second
	}
	spec, specErr := scansched.Parse(cfg.AI.DailyAt)

	opt := Options{
		Client:      llmClient,
		Audit:       lg,
		StateDir:    paths.StateDir,
		Actor:       "schedule",
		MaxLines:    cfg.AI.MaxLines,
		TopClusters: cfg.AI.TopClusters,
	}

	statePath := filepath.Join(paths.StateDir, "ai-schedule-state.json")
	running := false
	var mu sync.Mutex
	t := time.NewTicker(tickerInterval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			// 影子期到期自动 promote：始终运行，不依赖 DailyAt 配置。
			promoteExpired(cfg, opt, now.UTC(), lg)

			// 每日生成调度：仅当 DailyAt 配置合法时才检查是否触发。
			if specErr != nil {
				continue
			}
			mu.Lock()
			if running {
				mu.Unlock()
				continue
			}
			if !shouldRun(statePath, spec, now) {
				mu.Unlock()
				continue
			}
			running = true
			mu.Unlock()
			RunDaily(cfg, paths, lg, llmClient, statePath)
			mu.Lock()
			running = false
			mu.Unlock()
		}
	}
}

// RunDaily 执行一次每日调度：预处理所有日志源 → 有剩余行则调 Generate 产出草案。
// 影子期到期自动 promote 已由 Watch 统一在每次 tick 中处理，不在此重复。
func RunDaily(cfg *config.Config, paths config.Paths, lg *audit.Log, llmClient *llm.Client, statePath string) {
	now := time.Now().UTC()

	opt := Options{
		Client:      llmClient,
		Audit:       lg,
		StateDir:    paths.StateDir,
		Actor:       "schedule",
		MaxLines:    cfg.AI.MaxLines,
		TopClusters: cfg.AI.TopClusters,
	}

	// 预处理所有日志源。
	logPaths := make([]string, 0, len(cfg.AI.LogSources))
	for _, src := range cfg.AI.LogSources {
		logPaths = append(logPaths, src.LogPath)
	}
	result, err := RunPreprocess(logPaths, cfg.F2B.FilterDir)
	if err != nil {
		auditMsg(lg, "ai.scheduled_error", fmt.Sprintf("预处理失败: %v", err))
	} else {
		auditMsg(lg, "ai.scheduled_preprocess", fmt.Sprintf(
			"总行数=%d HTTP200=%d 去重剔除=%d 剩余=%d",
			result.TotalLines, result.HTTP200Lines, result.RemovedByDedup, len(result.Remaining)))
	}

	// 有剩余行则触发 AI 生成草案。
	if err == nil && len(result.Remaining) > 0 {
		// 将剩余行拼成日志内容传给 Generate。
		logContent := joinLines(result.Remaining)
		for _, src := range cfg.AI.LogSources {
			rec, genErr := Generate(nil, opt, Input{
				LogSource:     src.Name,
				LogPath:       src.LogPath,
				Hint:          src.Hint,
				Log:           []byte(logContent),
				DryRunLogPath: src.LogPath,
			})
			if genErr != nil {
				auditMsg(lg, "ai.scheduled_generate", fmt.Sprintf("生成失败: %v", genErr))
				continue
			}
			auditMsg(lg, "ai.scheduled_generate", fmt.Sprintf(
				"草案 %s 生成成功（状态=%s，干跑命中=%d）",
				rec.ID, rec.Status, rec.Gate.Matched))
		}
	} else if err == nil {
		auditMsg(lg, "ai.scheduled_skip", "无剩余日志行，跳过生成")
	}

	// 影子期到期自动 promote 已由 Watch 统一处理，不在此重复。

	// 更新调度状态，标记本次已运行。
	if err := saveScheduleState(statePath, now); err != nil {
		auditMsg(lg, "ai.scheduled_error", fmt.Sprintf("写入调度状态失败: %v", err))
	}
}

// promoteExpired 遍历所有 shadow 状态且 ShadowUntil 已到期的记录，自动 Promote 转正式。
func promoteExpired(cfg *config.Config, opt Options, now time.Time, lg *audit.Log) {
	recs, _, err := ListRecords(opt.StateDir)
	if err != nil {
		auditMsg(lg, "ai.scheduled_error", fmt.Sprintf("枚举草案记录失败: %v", err))
		return
	}
	for _, r := range recs {
		if r.Status != StatusShadow {
			continue
		}
		if r.ShadowUntil == nil {
			continue
		}
		if r.ShadowUntil.After(now) {
			continue
		}
		promoted, err := Promote(cfg, opt, r.ID, opt.actor())
		if err != nil {
			auditMsg(lg, "ai.scheduled_promote", fmt.Sprintf("草案 %s 自动 promote 失败: %v", r.ID, err))
			continue
		}
		auditMsg(lg, "ai.scheduled_promote", fmt.Sprintf("草案 %s 影子期到期，已自动转正式封禁", promoted.ID))
	}
}

// auditMsg 写入一条审计记录；lg 为 nil 时跳过。
func auditMsg(lg *audit.Log, action, detail string) {
	if lg == nil {
		return
	}
	_, _ = lg.Append(audit.Entry{
		Action: action,
		Result: "ok",
		Detail: map[string]any{"detail": detail},
	})
}

// joinLines 将行列表拼接为文本，用换行分隔。
func joinLines(lines []string) string {
	out := ""
	for i, l := range lines {
		if i > 0 {
			out += "\n"
		}
		out += l
	}
	return out
}
