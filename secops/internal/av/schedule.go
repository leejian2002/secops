// schedule.go 是病毒扫描的调度器：全盘定时 + 增量游标 + 命中即时告警。
//
// 与 report.Watch 同一种结构：daemon 里起一个 goroutine，每 30 秒问一次"有没有到点的活"。
// 不做 cron 解析；全盘用 "SUN 03:00" / "03:00"，增量用固定间隔。
//
// 失败不吞：扫描失败、引擎缺失、某个根目录不可读都会写审计（av.scan result=error），
// 并把游标推进到本次尝试时间，避免每 30 秒重试一次。
package av

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/scansched"
)

// fullRetryCooldown 全盘失败后的重试间隔，防止持久故障时每 30 秒重跑。
const fullRetryCooldown = 30 * time.Minute

// fullRunning 标记当前是否有全盘扫描在执行。与扫描游标共用 stateMu 保护，
// 保证"检查并设置"与游标读写是原子的，避免多轮触发堆叠多个全盘 goroutine。
var fullRunning bool

// stateMu 保护扫描游标的读-改-写和 fullRunning 标志。
// 全盘扫描异步执行后，全盘 goroutine 与 Watch 循环的增量扫描可能并发
// 修改 ScanState，必须串行化。
var stateMu sync.Mutex

// ScanState 是扫描调度游标（daemon 重启后继续，不会重复全盘）。
type ScanState struct {
	Version         int       `json:"version"`
	LastIncremental time.Time `json:"last_incremental"`
	LastFull        time.Time `json:"last_full"`
	// FullAttemptFor/At 记录"某个全盘触发点尝试过但失败了"，用于退避重试。
	FullAttemptFor time.Time `json:"full_attempt_for,omitempty"`
	FullAttemptAt  time.Time `json:"full_attempt_at,omitempty"`
	LastHits       int       `json:"last_hits"`
	LastError      string    `json:"last_error,omitempty"`
	LastErrorAt    time.Time `json:"last_error_at,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// ScanStatePath 返回调度游标文件路径。
func ScanStatePath(stateDir string) string { return filepath.Join(stateDir, "av-scan-state.json") }

// LoadScanState 读取游标；文件不存在返回空状态。
func LoadScanState(path string) (ScanState, error) {
	st := ScanState{Version: 1}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return ScanState{Version: 1}, fmt.Errorf("扫描游标损坏 %s: %w", path, err)
	}
	if st.Version == 0 {
		st.Version = 1
	}
	return st, nil
}

// SaveScanState 原子写入游标。
func SaveScanState(path string, st ScanState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	st.UpdatedAt = time.Now().UTC()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".av-scan-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// DuePlan 表示本轮该做什么。
type DuePlan struct {
	Full        bool
	FullTrigger time.Time
	Incremental bool
	IncSince    time.Time
}

// PlanDue 计算本轮是否该跑全盘 / 增量。纯函数，便于单测。
func PlanDue(cfg *config.Config, st ScanState, now time.Time, loc *time.Location) (DuePlan, error) {
	var p DuePlan
	if !cfg.AV.Enabled {
		return p, nil
	}
	if cfg.AV.FullScanEnabled {
		sp, err := scansched.Parse(cfg.AV.FullScanAt)
		if err != nil {
			return p, fmt.Errorf("av.full_scan_at 无效: %w", err)
		}
		trig := sp.Latest(now, loc)
		recentlyFailed := st.FullAttemptFor.Equal(trig) && now.Sub(st.FullAttemptAt) < fullRetryCooldown
		if st.LastFull.Before(trig) && !recentlyFailed {
			p.Full = true
			p.FullTrigger = trig
		}
	}
	if cfg.AV.IncrementalEnabled {
		interval := time.Duration(cfg.AV.IncrementalMinutes) * time.Minute
		if interval <= 0 {
			interval = 10 * time.Minute
		}
		switch {
		case st.LastIncremental.IsZero():
			// 第一次没有游标：只回看一个间隔，避免刚装好就把整盘当增量扫一遍。
			p.Incremental = true
			p.IncSince = now.Add(-interval)
		case now.Sub(st.LastIncremental) >= interval:
			p.Incremental = true
			// 回退 2 分钟重叠，覆盖"游标之后、扫描开始之前"仍在写入的文件。
			p.IncSince = st.LastIncremental.Add(-2 * time.Minute)
		}
	}
	return p, nil
}

// DueResult 是一次调度的结果。
type DueResult struct {
	Plan    DuePlan      `json:"plan"`
	Reports []ScanReport `json:"reports,omitempty"`
	Error   string       `json:"error,omitempty"`
}

// RunDue 执行本轮到期的扫描。daemon 与测试都走这个入口。
func RunDue(cfg *config.Config, p config.Paths, lg *audit.Log, now time.Time) DueResult {
	var res DueResult
	if now.IsZero() {
		now = time.Now()
	}
	st, err := LoadScanState(ScanStatePath(p.StateDir))
	if err != nil {
		// 游标损坏不能阻止安全扫描：重建游标并留审计。
		st = ScanState{Version: 1}
		if lg != nil {
			lg.Append(audit.Entry{Actor: "scheduler", Action: "av.state", Target: "scan-state",
				Result: "error", Detail: map[string]any{"error": err.Error(), "recover": "reset"}})
		}
	}
	plan, err := PlanDue(cfg, st, now, time.Local)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Plan = plan
	if !plan.Full && !plan.Incremental {
		return res
	}

	// 计划扫描也走同一套降级逻辑：clamd 没跑先尝试启动，起不来就用 clamscan 扫完，
	// 而不是每 10 分钟失败一次。
	eng, engNote, derr := SelectEngine(true, 30*time.Second)
	if derr != nil {
		res.Error = derr.Error()
		// 引擎选不到也推进游标并留退避，避免每 30 秒重试一次。
		stateMu.Lock()
		st2, _ := LoadScanState(ScanStatePath(p.StateDir))
		if plan.Full {
			st2.FullAttemptFor = plan.FullTrigger
			st2.FullAttemptAt = now
		}
		if plan.Incremental {
			st2.LastIncremental = now
		}
		st2.LastError = derr.Error()
		st2.LastErrorAt = now
		_ = SaveScanState(ScanStatePath(p.StateDir), st2)
		stateMu.Unlock()
		if lg != nil {
			lg.Append(audit.Entry{Actor: "scheduler", Action: "av.scan", Target: "engine",
				Result: "error", Detail: map[string]any{"error": derr.Error()}})
		}
		return res
	}

	q := Quarantine{Dir: p.QuarDir}
	excludes := append([]string{}, cfg.AV.ExcludeDirs...)
	// 隔离区自身必须排除：否则全盘扫描会把隔离样本再扫一遍、再隔离一次。
	excludes = append(excludes, p.QuarDir)

	// 第二个引擎按配置解析一次，本轮全盘/增量共用同一份规则。
	yr, yaraNote := ResolveYara(cfg.AV.ScanYara, p.StateDir, cfg.AV.YaraRulesDirs)
	engNote = joinNotes(engNote, yaraNote)

	// 全盘扫描异步执行：发起后立即返回，不阻塞 Watch 循环，增量扫描照常调度。
	// fullRunning 与扫描游标共用 stateMu，保证"检查并置位"与游标读写原子。
	if plan.Full {
		stateMu.Lock()
		if fullRunning {
			// 已有全盘在跑，跳过本轮发起。
			stateMu.Unlock()
		} else {
			fullRunning = true
			stateMu.Unlock()
			go runFullScan(cfg, p, lg, eng, engNote, yr, q, excludes, plan.FullTrigger)
		}
	}

	// 增量扫描保持同步执行，结果直接写入 DueResult 供调用方观察。
	if plan.Incremental {
		rep, runErr := Execute(eng, ScanRequest{
			Mode:          "incremental",
			Roots:         firstNonEmpty(cfg.AV.IncrementalRoots, cfg.AV.FullScanRoots, cfg.AV.ScanRoots),
			Since:         plan.IncSince,
			ExcludeDirs:   excludes,
			MaxFileSizeMB: cfg.AV.MaxFileSizeMB,
			Action:        cfg.AV.Action,
			Yara:          yr,
		}, q, lg, "scheduler")
		rep.EngineNote = engNote
		res.Reports = append(res.Reports, rep)
		LogScan(lg, "scheduler", rep)
		// 记录执行历史：无论成败都记，失败时 status=error 会带上原因。
		_ = AppendHistory(HistoryPath(p.StateDir), rep)
		if _, aerr := Alert(cfg, lg, "scheduler", rep.Mode, rep); aerr != nil {
			// 告警失败已写审计，不改变扫描结论
			_ = aerr
		}

		// 无论成败都推进游标：失败后 10 分钟再试，而不是每 30 秒重试一次。
		stateMu.Lock()
		st2, serr := LoadScanState(ScanStatePath(p.StateDir))
		if serr != nil {
			st2 = ScanState{Version: 1}
		}
		st2.LastIncremental = rep.StartedAt
		st2.LastHits = len(rep.Hits)
		if runErr != nil {
			st2.LastError = runErr.Error()
			st2.LastErrorAt = rep.StartedAt
		} else {
			st2.LastError = ""
			st2.LastErrorAt = time.Time{}
		}
		_ = SaveScanState(ScanStatePath(p.StateDir), st2)
		stateMu.Unlock()
	}
	return res
}

// runFullScan 在独立 goroutine 中执行全盘扫描，完成后更新游标并释放 fullRunning。
// 不阻塞 Watch 循环，增量扫描可在此期间正常调度。
func runFullScan(cfg *config.Config, p config.Paths, lg *audit.Log, eng Engine, engNote string, yr *YaraEngine, q Quarantine, excludes []string, trigger time.Time) {
	rep, runErr := Execute(eng, ScanRequest{
		Mode:          "full",
		Roots:         firstNonEmpty(cfg.AV.FullScanRoots, cfg.AV.ScanRoots),
		ExcludeDirs:   excludes,
		MaxFileSizeMB: cfg.AV.MaxFileSizeMB,
		Action:        cfg.AV.Action,
		Yara:          yr,
	}, q, lg, "scheduler")
	rep.EngineNote = engNote
	LogScan(lg, "scheduler", rep)
	// 记录执行历史：全盘完成后同样留档，供前端展示计划执行情况。
	_ = AppendHistory(HistoryPath(p.StateDir), rep)
	if _, aerr := Alert(cfg, lg, "scheduler", rep.Mode, rep); aerr != nil {
		// 告警失败已写审计，不改变扫描结论
		_ = aerr
	}

	stateMu.Lock()
	defer stateMu.Unlock()
	st, serr := LoadScanState(ScanStatePath(p.StateDir))
	if serr != nil {
		st = ScanState{Version: 1}
	}
	st.FullAttemptFor = trigger
	st.FullAttemptAt = rep.StartedAt
	if runErr == nil {
		st.LastFull = trigger
	}
	// 全盘已覆盖本轮，把增量游标一并推进，避免 30 秒后又跑一次增量。
	st.LastIncremental = rep.StartedAt
	st.LastHits = len(rep.Hits)
	if runErr != nil {
		st.LastError = runErr.Error()
		st.LastErrorAt = rep.StartedAt
	} else {
		st.LastError = ""
		st.LastErrorAt = time.Time{}
	}
	_ = SaveScanState(ScanStatePath(p.StateDir), st)
	fullRunning = false
}

// Watch 是 daemon 的扫描调度循环。
//
// 刻意不在这里因"当前未启用"而退出：扫描计划可以在 Web 上随时打开，
// 调度器一旦退出就不会再回来。是否该跑由每轮的 PlanDue 决定。
//
// 全盘扫描已改为异步执行：RunDue 发起全盘后立即返回，本轮不会阻塞，
// 增量扫描和其他到期任务照常调度。全盘 goroutine 完成后自行更新游标。
func Watch(cfg *config.Config, p config.Paths, lg *audit.Log, every time.Duration, stop <-chan struct{}) {
	if every <= 0 {
		every = 30 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		RunDue(cfg, p, lg, time.Now())
	}
}

func firstNonEmpty(lists ...[]string) []string {
	for _, l := range lists {
		if len(l) > 0 {
			return l
		}
	}
	return nil
}
