// realtime.go 是文件实时监控：依赖 inotify-tools 的 inotifywait。
//
// 定位：定时全盘/增量是"兜底"，实时监控负责"落地即检"——webshell 被写进来的
// 那一秒就应该发现，而不是等下一轮扫描。
//
// 边界（刻意保守）：
//   - 不做"拦截"（inotify 只能观察，拦写入要 fanotify/LSM），只做"发现即隔离"。
//   - 缺 inotify-tools 时明确提示，不静默不监控。
//   - 事件必须节流：同一文件合并窗口（默认 1.5s）+ 队列上限，超限丢弃并计数，
//     避免"解压一个大包"把扫描队列打爆。
//   - 复用同一套 Execute/隔离/告警/审计，不另建一套处置逻辑。
package av

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
)

// RealtimeStatus 是给管理台看的实时监控状态。
type RealtimeStatus struct {
	Enabled   bool      `json:"enabled"`
	Available bool      `json:"available"`
	Running   bool      `json:"running"`
	Binary    string    `json:"binary,omitempty"`
	Dirs      []string  `json:"dirs,omitempty"`
	Exclude   []string  `json:"exclude,omitempty"`
	Message   string    `json:"message,omitempty"`
	Queued    int       `json:"queued"`
	Scanned   int       `json:"scanned"`
	Hits      int       `json:"hits"`
	Dropped   int       `json:"dropped"`
	Errors    int       `json:"errors"`
	LastEvent time.Time `json:"last_event_at,omitempty"`
	LastScan  time.Time `json:"last_scan_at,omitempty"`
	LastError string    `json:"last_error,omitempty"`
	StartedAt time.Time `json:"started_at,omitempty"`
}

var (
	rtMu   sync.Mutex
	rtStat RealtimeStatus
)

// RealtimeSnapshot 返回当前状态副本（API 用）。
func RealtimeSnapshot(cfg *config.Config) RealtimeStatus {
	rtMu.Lock()
	defer rtMu.Unlock()
	st := rtStat
	st.Enabled = cfg.AV.RealtimeEnabled
	if st.Dirs == nil {
		st.Dirs = realtimeDirs(cfg)
	}
	if !st.Enabled && st.Message == "" {
		st.Message = "实时监控未启用：在配置里设 av.realtime_enabled=true 后重启 secopsd"
	}
	if st.Enabled && !st.Running && st.Message == "" {
		st.Message = "实时监控已启用但进程未运行（看 last_error）"
	}
	return st
}

func realtimeDirs(cfg *config.Config) []string {
	if len(cfg.AV.RealtimeDirs) > 0 {
		return cfg.AV.RealtimeDirs
	}
	if len(cfg.AV.IncrementalRoots) > 0 {
		return cfg.AV.IncrementalRoots
	}
	if len(cfg.AV.FullScanRoots) > 0 {
		return cfg.AV.FullScanRoots
	}
	return cfg.AV.ScanRoots
}

func realtimeExcludes(cfg *config.Config, p config.Paths) []string {
	out := append([]string{}, cfg.AV.ExcludeDirs...)
	out = append(out, cfg.AV.RealtimeExclude...)
	out = append(out, p.QuarDir)
	return out
}

// throttle 是纯逻辑的节流器：同一路径的多次事件合并成一个待检项，
// 队列满时直接丢弃并计数（宁可少检一次，也不让队列无限增长）。
type throttle struct {
	debounce time.Duration
	max      int
	pending  map[string]time.Time
	dropped  int
}

func newThrottle(debounce time.Duration, max int) *throttle {
	if debounce <= 0 {
		debounce = 1500 * time.Millisecond
	}
	if max <= 0 {
		max = 512
	}
	return &throttle{debounce: debounce, max: max, pending: map[string]time.Time{}}
}

// Offer 记录一次事件；返回是否因为队列满被丢弃。
func (t *throttle) Offer(path string, now time.Time) bool {
	if _, ok := t.pending[path]; ok {
		t.pending[path] = now.Add(t.debounce)
		return false
	}
	if len(t.pending) >= t.max {
		t.dropped++
		return true
	}
	t.pending[path] = now.Add(t.debounce)
	return false
}

// Due 取走到期（稳定 debounce 窗口已过）的路径，最多 limit 个。
func (t *throttle) Due(now time.Time, limit int) []string {
	var out []string
	for p, at := range t.pending {
		if at.After(now) {
			continue
		}
		out = append(out, p)
		delete(t.pending, p)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func (t *throttle) Len() int { return len(t.pending) }

// BuildInotifyExclude 把排除目录编成 inotifywait 的 --exclude 正则。
// inotifywait 用 POSIX 扩展正则，这里只 QuoteMeta + 锚定目录边界。
func BuildInotifyExclude(dirs []string) string {
	var parts []string
	for _, d := range dirs {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		// 用 path（斜杠语义）而不是 filepath：inotifywait 的正则按 Linux 路径匹配，
		// 在非 Linux 上构建/单测时 filepath.Clean 会把 /proc 变成 \proc。
		parts = append(parts, regexp.QuoteMeta(path.Clean(d))+`(/|$)`)
	}
	if len(parts) == 0 {
		return ""
	}
	return "^(" + strings.Join(parts, "|") + ")"
}

func rtSet(fn func(*RealtimeStatus)) {
	rtMu.Lock()
	fn(&rtStat)
	rtMu.Unlock()
}

// WatchRealtime 是 daemon 里的实时监控循环。
//
// 进程异常退出会重启（最多连续 5 次，间隔 2s），并把最后错误写进状态与审计，
// 保证"看起来在跑但实际没监控"不会发生。
func WatchRealtime(cfg *config.Config, p config.Paths, lg *audit.Log, stop <-chan struct{}) {
	if !cfg.AV.RealtimeEnabled {
		rtSet(func(s *RealtimeStatus) {
			s.Enabled, s.Running = false, false
			s.Dirs = realtimeDirs(cfg)
			s.Message = "实时监控未启用（av.realtime_enabled=false）：只跑定时全盘/增量扫描"
		})
		return
	}
	bin, err := exec.LookPath("inotifywait")
	if err != nil {
		msg := "实时监控依赖 inotify-tools，但本机找不到 inotifywait：apt install inotify-tools（Debian/Ubuntu）或 dnf install inotify-tools；" +
			"装好后重启 secopsd。当前不会监控任何目录"
		rtSet(func(s *RealtimeStatus) {
			s.Enabled, s.Available, s.Running = true, false, false
			s.Dirs, s.Exclude = realtimeDirs(cfg), realtimeExcludes(cfg, p)
			s.Message, s.LastError = msg, msg
		})
		if lg != nil {
			lg.Append(audit.Entry{Actor: "realtime", Action: "av.realtime", Target: "inotifywait",
				Result: "error", Detail: map[string]any{"error": msg, "dirs": realtimeDirs(cfg)}})
		}
		return
	}

	dirs := realtimeDirs(cfg)
	excludes := realtimeExcludes(cfg, p)
	th := newThrottle(time.Duration(cfg.AV.RealtimeDebounceMS)*time.Millisecond, cfg.AV.RealtimeMaxQueue)
	rtSet(func(s *RealtimeStatus) {
		s.Enabled, s.Available, s.Running = true, true, true
		s.Binary, s.Dirs, s.Exclude = bin, dirs, excludes
		s.StartedAt = time.Now()
		s.Message = "实时监控中（inotifywait）"
	})
	if lg != nil {
		lg.Append(audit.Entry{Actor: "realtime", Action: "av.realtime", Target: "start",
			Result: "ok", Detail: map[string]any{"dirs": dirs, "binary": bin,
				"debounce_ms": cfg.AV.RealtimeDebounceMS, "max_queue": cfg.AV.RealtimeMaxQueue}})
	}

	attempt := 0
	for {
		select {
		case <-stop:
			rtSet(func(s *RealtimeStatus) { s.Running = false; s.Message = "实时监控已停止" })
			return
		default:
		}
		ranFor := runInotify(cfg, p, lg, bin, dirs, excludes, th, stop)
		select {
		case <-stop:
			rtSet(func(s *RealtimeStatus) { s.Running = false; s.Message = "实时监控已停止" })
			return
		default:
		}
		if ranFor > 30*time.Second {
			attempt = 0
		}
		attempt++
		if attempt > 5 {
			msg := "inotifywait 连续 5 次异常退出，已停止实时监控（看 last_error）"
			rtSet(func(s *RealtimeStatus) { s.Running = false; s.Message = msg })
			if lg != nil {
				lg.Append(audit.Entry{Actor: "realtime", Action: "av.realtime", Target: "stop",
					Result: "error", Detail: map[string]any{"error": msg}})
			}
			return
		}
		time.Sleep(2 * time.Second)
	}
}

// runInotify 跑一次 inotifywait 直到进程退出或收到 stop；返回运行时长。
func runInotify(cfg *config.Config, p config.Paths, lg *audit.Log, bin string,
	dirs, excludes []string, th *throttle, stop <-chan struct{}) time.Duration {
	start := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()

	args := []string{"-m", "-r", "-q", "-e", "close_write,create,moved_to", "--format", "%w%f"}
	if re := BuildInotifyExclude(excludes); re != "" {
		args = append(args, "--exclude", re)
	}
	args = append(args, dirs...)
	cmd := exec.CommandContext(ctx, bin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		rtSet(func(s *RealtimeStatus) { s.LastError = err.Error() })
		return 0
	}
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		msg := "启动 inotifywait 失败：" + err.Error()
		rtSet(func(s *RealtimeStatus) { s.LastError = msg; s.Errors++ })
		return 0
	}

	events := make(chan string, 1024)
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		for sc.Scan() {
			events <- sc.Text()
		}
		close(events)
	}()

	maxBytes := int64(cfg.AV.MaxFileSizeMB) * 1024 * 1024
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case line, ok := <-events:
			if !ok {
				_ = cmd.Wait()
				rtSet(func(s *RealtimeStatus) {
					if s.Running {
						s.LastError = "inotifywait 已退出，正在重启"
					}
				})
				return time.Since(start)
			}
			path := strings.TrimSpace(line)
			if path == "" || !filepath.IsAbs(path) {
				continue
			}
			fi, serr := os.Lstat(path)
			if serr != nil || !fi.Mode().IsRegular() {
				continue
			}
			if maxBytes > 0 && fi.Size() > maxBytes {
				continue
			}
			if isExcludedDir(path, excludes) {
				continue
			}
			now := time.Now()
			dropped := th.Offer(path, now)
			rtSet(func(s *RealtimeStatus) {
				s.LastEvent = now
				s.Queued = th.Len()
				if dropped {
					s.Dropped++
				}
			})
		case <-tick.C:
			batch := th.Due(time.Now(), 64)
			if len(batch) == 0 {
				continue
			}
			scanRealtimeBatch(cfg, p, lg, batch)
			rtSet(func(s *RealtimeStatus) { s.Queued = th.Len() })
		case <-ctx.Done():
			_ = cmd.Wait()
			return time.Since(start)
		}
	}
}

// scanRealtimeBatch 用统一链路扫描一批文件：ClamAV（+YARA）→ 隔离/告警/审计。
func scanRealtimeBatch(cfg *config.Config, p config.Paths, lg *audit.Log, batch []string) {
	eng, note, err := SelectEngine(false, 0)
	if err != nil {
		msg := "实时监控送检失败：" + err.Error()
		rtSet(func(s *RealtimeStatus) { s.LastError = msg; s.Errors++ })
		if lg != nil {
			lg.Append(audit.Entry{Actor: "realtime", Action: "av.scan", Target: "engine",
				Result: "error", Detail: map[string]any{"error": msg, "files": len(batch)}})
		}
		return
	}
	yr, ynote := ResolveYara(cfg.AV.ScanYara, cfg.AV.YaraRulesDirs)
	req := ScanRequest{
		Mode: "realtime", Roots: batch,
		MaxFileSizeMB: cfg.AV.MaxFileSizeMB, Action: cfg.AV.Action,
		Yara: yr,
	}
	rep, runErr := Execute(eng, req, Quarantine{Dir: p.QuarDir}, lg, "realtime")
	rep.EngineNote = joinNotes(note, ynote)
	LogScan(lg, "realtime", rep)
	if len(rep.Hits) > 0 {
		_, _ = Alert(cfg, lg, "realtime", rep.Mode, rep)
	}
	rtSet(func(s *RealtimeStatus) {
		s.Scanned += len(batch)
		s.Hits += len(rep.Hits)
		s.LastScan = time.Now()
		if runErr != nil {
			s.LastError = runErr.Error()
			s.Errors++
		}
	})
}

// JoinNotes 把多个引擎的说明拼成一条，空值跳过（CLI/API/调度器共用）。
func JoinNotes(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "；")
}

// joinNotes 是包内旧名，保留给现有调用点。
func joinNotes(parts ...string) string { return JoinNotes(parts...) }

// RealtimeHint 在配置启用但依赖缺失时给出可执行提示（CLI/文档共用）。
func RealtimeHint(st RealtimeStatus) string {
	if !st.Enabled {
		return "未启用：config.json 里设 av.realtime_enabled=true 并重启 secopsd"
	}
	if !st.Available {
		return "缺少 inotify-tools：apt install inotify-tools / dnf install inotify-tools"
	}
	return fmt.Sprintf("监控 %d 个目录，队列 %d，已送检 %d 个文件", len(st.Dirs), st.Queued, st.Scanned)
}
