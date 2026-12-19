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
	"bytes"
	"context"
	"fmt"
	"io"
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
	// LastHit 是最近一次真正命中（有 Hits 增长）的时间；只有队列里有文件走过不算。
	LastHit   time.Time `json:"last_hit_at,omitempty"`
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
	cfgDirs := realtimeDirs(cfg)
	// 状态里的目录还是上一轮配置（刚保存开关/目录、supervisor 还没轮到的那 1~2 秒）。
	staleDirs := !sameStrings(st.Dirs, cfgDirs)
	// 未运行时目录以配置为准，不能把上一轮的旧目录回给界面。
	if !st.Running {
		st.Dirs = cfgDirs
	}
	if !st.Enabled && st.Message == "" {
		st.Message = "实时监控未启用：只跑定时全盘/增量扫描（在管理台打开后约 2 秒生效，无需重启服务）"
	}
	if st.Enabled && !st.Running {
		switch {
		case st.Message == "":
			st.Message = "实时监控已启用但进程未运行（看 last_error）"
		case strings.HasPrefix(st.Message, "实时监控未启用") || staleDirs:
			// 上一轮还是"未启用/旧目录"，这一轮配置刚改：别把旧错误当成当前状态。
			st.Message = "已开启：supervisor 会在约 2 秒内按最新目录拉起 inotifywait（无需重启 secopsd）"
		}
	}
	return st
}

// sameStrings 比较两个路径列表（顺序敏感，与 inotifywait 的参数一致）。
func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// rtLastError 取最近一次错误（runRealtime 在放弃重试时拼提示用）。
func rtLastError() string {
	rtMu.Lock()
	defer rtMu.Unlock()
	return rtStat.LastError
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

// realtimePollEvery 是 supervisor 比对配置的间隔：管理台保存后最多这么久就生效。
const realtimePollEvery = 2 * time.Second

// ValidateRealtimeDirs 检查监控目录是否可用，返回"目录 + 具体原因"的列表（空 = 全部可用）。
//
// 只报问题，不 panic：管理台直接把原因展示给用户，daemon 用它决定"要不要启动
// inotifywait"，避免让外部进程抛一屏 stderr 或者静默不监控。
func ValidateRealtimeDirs(dirs []string) []string {
	var out []string
	for _, d := range dirs {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if !path.IsAbs(d) {
			out = append(out, fmt.Sprintf("%s 不是绝对路径（要以 / 开头）", d))
			continue
		}
		fi, err := os.Stat(d)
		if err != nil {
			if os.IsNotExist(err) {
				out = append(out, d+" 不存在")
			} else {
				out = append(out, d+" 不可访问："+err.Error())
			}
			continue
		}
		if !fi.IsDir() {
			out = append(out, d+" 不是目录")
			continue
		}
		f, err := os.Open(d)
		if err != nil {
			out = append(out, d+" 不可读："+err.Error())
			continue
		}
		_, rerr := f.Readdirnames(1)
		f.Close()
		// 空目录会返回 io.EOF，属于正常；其余错误说明没读权限。
		if rerr != nil && rerr != io.EOF {
			out = append(out, d+" 不可读（列目录失败）："+rerr.Error())
		}
	}
	return out
}

// realtimeChild 是一次 inotifywait 工作循环的句柄。
type realtimeChild struct {
	stop chan struct{}
	done chan struct{}
}

// realtimeSupervisor 让"管理台改开关/目录"立刻生效：
// 每 2 秒比对一次当前配置与子循环实际使用的参数，需要时启停或重启 inotifywait。
//
// 这样用户不用手工重启 secopsd，也不会出现"界面显示已启用、进程其实没起来"：
// 依赖缺失、目录不存在/不可读都会在同一处校验并写进状态与审计。
type realtimeSupervisor struct {
	cfg   *config.Config
	p     config.Paths
	lg    *audit.Log
	child *realtimeChild
	key   string // 子循环当前监控的目录快照（用 \x00 拼接）
	note  string // 上一次写入审计的原因，用于去重
	on    bool   // 上一轮是否为"启用"状态
}

// WatchRealtime 是 daemon 里的实时监控 supervisor。
//
// 刻意不因"当前未启用"而退出：开关可以在管理台随时打开，
// 循环一旦退出就不会再回来（与 av.Watch 同一条原则）。
func WatchRealtime(cfg *config.Config, p config.Paths, lg *audit.Log, stop <-chan struct{}) {
	sup := &realtimeSupervisor{cfg: cfg, p: p, lg: lg}
	t := time.NewTicker(realtimePollEvery)
	defer t.Stop()
	for {
		sup.reconcile()
		select {
		case <-stop:
			sup.stopChild()
			rtSet(func(s *RealtimeStatus) {
				s.Running, s.Queued = false, 0
				s.Message = "实时监控已停止（secopsd 退出）"
			})
			return
		case <-t.C:
		}
	}
}

func (sup *realtimeSupervisor) stopChild() {
	if sup.child == nil {
		return
	}
	close(sup.child.stop)
	<-sup.child.done
	sup.child = nil
}

// auditOnce 只在原因变化时写审计，避免每 2 秒轮询都把同一条错误刷进审计。
func (sup *realtimeSupervisor) auditOnce(result, target, note string, dirs []string) {
	if sup.lg == nil || sup.note == note {
		return
	}
	sup.note = note
	sup.lg.Append(audit.Entry{Actor: "realtime", Action: "av.realtime", Target: target,
		Result: result, Detail: map[string]any{"note": note, "dirs": dirs}})
}

func (sup *realtimeSupervisor) reconcile() {
	// 子循环可能因 inotifywait 连续失败自行结束（状态里已写明原因），先回收句柄。
	if sup.child != nil {
		select {
		case <-sup.child.done:
			sup.child, sup.key = nil, ""
		default:
		}
	}
	dirs := realtimeDirs(sup.cfg)
	excludes := realtimeExcludes(sup.cfg, sup.p)

	if !sup.cfg.AV.RealtimeEnabled {
		wasOn := sup.on
		sup.stopChild()
		sup.key, sup.note, sup.on = "", "", false
		rtSet(func(s *RealtimeStatus) {
			s.Enabled, s.Available, s.Running, s.Queued = false, false, false, 0
			s.Dirs, s.Exclude = dirs, excludes
			s.Message = "实时监控未启用：只跑定时全盘/增量扫描（在管理台打开后约 2 秒生效，无需重启服务）"
			s.LastError = ""
		})
		if wasOn && sup.lg != nil {
			sup.lg.Append(audit.Entry{Actor: "realtime", Action: "av.realtime", Target: "stop",
				Result: "ok", Detail: map[string]any{"reason": "管理台关闭实时监控", "dirs": len(dirs)}})
		}
		return
	}

	// 依赖与目录先查清楚：原因写进状态，而不是让 inotifywait 抛 stderr 或静默不监控。
	// 目录问题排在依赖前面：那是用户刚填的值，先指出更好改。
	bin, lookErr := exec.LookPath("inotifywait")
	problems := ValidateRealtimeDirs(dirs)
	var note string
	switch {
	case len(dirs) == 0:
		note = "实时监控已开启但没有可监控目录：填写至少一个绝对路径（留空会回退到增量/全盘/基础扫描根，目前都为空）"
	case len(problems) > 0:
		note = "实时监控已开启，但监控目录不可用：" + strings.Join(problems, "；")
	case lookErr != nil:
		note = "实时监控依赖 inotify-tools，但本机找不到 inotifywait：" +
			"Debian/Ubuntu 执行 apt install inotify-tools，RHEL/CentOS/Fedora 执行 dnf install inotify-tools，" +
			"openSUSE 执行 zypper install inotify-tools；装好后约 2 秒自动开始，无需重启 secopsd"
	}
	if note != "" {
		sup.stopChild()
		sup.key, sup.on = "", true
		rtSet(func(s *RealtimeStatus) {
			s.Enabled, s.Available, s.Running, s.Queued = true, lookErr == nil, false, 0
			s.Dirs, s.Exclude = dirs, excludes
			s.Message, s.LastError = note, note
		})
		sup.auditOnce("error", "precheck", note, dirs)
		return
	}

	key := strings.Join(dirs, "\x00")
	sup.on = true
	if sup.child != nil && sup.key == key {
		return
	}
	// 目录变了（或首次启动）：先停旧进程，再按新目录起。
	sup.stopChild()
	sup.key, sup.note = key, ""
	c := &realtimeChild{stop: make(chan struct{}), done: make(chan struct{})}
	sup.child = c
	go func() {
		defer close(c.done)
		runRealtime(sup.cfg, sup.p, sup.lg, bin, dirs, excludes, c.stop)
	}()
}

// runRealtime 是单个 inotifywait 工作循环（由 supervisor 启停）。
//
// 前置条件（开关、依赖、目录可读）已在 reconcile 里检查过；这里负责跑、节流、
// 送检，并在 inotifywait 异常退出时重试（连续失败后放慢到 30 秒一次，不退出）。
func runRealtime(cfg *config.Config, p config.Paths, lg *audit.Log, bin string,
	dirs, excludes []string, stop <-chan struct{}) {
	th := newThrottle(time.Duration(cfg.AV.RealtimeDebounceMS)*time.Millisecond, cfg.AV.RealtimeMaxQueue)
	rtSet(func(s *RealtimeStatus) {
		s.Enabled, s.Available, s.Running = true, true, true
		s.Binary, s.Dirs, s.Exclude = bin, dirs, excludes
		s.StartedAt = time.Now()
		s.Queued, s.LastError = 0, ""
		s.Message = "实时监控中（inotifywait）：落地即检，命中按当前处置动作隔离/告警"
	})
	if lg != nil {
		lg.Append(audit.Entry{Actor: "realtime", Action: "av.realtime", Target: "start",
			Result: "ok", Detail: map[string]any{"dirs": dirs, "binary": bin,
				"debounce_ms": cfg.AV.RealtimeDebounceMS, "max_queue": cfg.AV.RealtimeMaxQueue}})
	}

	attempt := 0
	warned := false
	for {
		select {
		case <-stop:
			rtSet(func(s *RealtimeStatus) {
				s.Running, s.Queued = false, 0
				s.Message = "实时监控已停止（开关关闭或目录变更）"
			})
			return
		default:
		}
		ranFor := runInotify(cfg, p, lg, bin, dirs, excludes, th, stop)
		select {
		case <-stop:
			rtSet(func(s *RealtimeStatus) {
				s.Running, s.Queued = false, 0
				s.Message = "实时监控已停止（开关关闭或目录变更）"
			})
			return
		default:
		}
		if ranFor > 30*time.Second {
			attempt = 0
			warned = false
		}
		attempt++
		if attempt > 5 {
			if !warned {
				warned = true
				msg := "inotifywait 连续 5 次异常退出，已暂停并放慢到 30 秒重试一次"
				if e := rtLastError(); e != "" {
					msg += "；最后错误：" + e
				}
				rtSet(func(s *RealtimeStatus) {
					s.Running, s.Queued = false, 0
					s.Message = msg
					s.Errors++
				})
				if lg != nil {
					lg.Append(audit.Entry{Actor: "realtime", Action: "av.realtime", Target: "stop",
						Result: "error", Detail: map[string]any{"error": msg}})
				}
			}
			select {
			case <-stop:
				rtSet(func(s *RealtimeStatus) {
					s.Running, s.Queued = false, 0
					s.Message = "实时监控已停止（开关关闭或目录变更）"
				})
				return
			case <-time.After(30 * time.Second):
			}
			continue
		}
		select {
		case <-stop:
			rtSet(func(s *RealtimeStatus) {
				s.Running, s.Queued = false, 0
				s.Message = "实时监控已停止（开关关闭或目录变更）"
			})
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// limitedBuffer 只保留前 4KB 的 stderr，避免异常进程把内存刷爆。
type limitedBuffer struct{ buf bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if left := 4096 - b.buf.Len(); left > 0 {
		if len(p) < left {
			left = len(p)
		}
		b.buf.Write(p[:left])
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }

// inotifyExitMessage 把退出码与 stderr 变成用户能行动的原因：
// 缺 watch 配额、某个目录不可访问都会在这里露出原文，而不是"已退出，正在重启"。
func inotifyExitMessage(waitErr error, stderr string) string {
	detail := strings.TrimSpace(stderr)
	if i := strings.IndexByte(detail, '\n'); i >= 0 {
		detail = strings.TrimSpace(detail[:i])
	}
	msg := "inotifywait 已退出"
	if detail != "" {
		msg = "inotifywait 已退出：" + detail
	} else if waitErr != nil && !strings.Contains(waitErr.Error(), "killed") {
		msg += "（" + waitErr.Error() + "）"
	}
	if strings.Contains(detail, "upper limit on inotify watches") {
		msg += "；inotify watch 配额已用尽：调大 fs.inotify.max_user_watches（如 524288）或缩小监控目录"
	}
	return msg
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
	// inotifywait 的真正失败原因（watch 配额用尽、目录不可访问）都写在 stderr 上，
	// 必须收下来展示，否则界面只能看到"已退出，正在重启"这种没用的信息。
	var stderr limitedBuffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		msg := "启动 inotifywait 失败：" + err.Error()
		rtSet(func(s *RealtimeStatus) { s.LastError = msg; s.Errors++ })
		return 0
	}
	rtSet(func(s *RealtimeStatus) {
		s.Running, s.Available = true, true
		s.LastError = ""
		s.Message = "实时监控中（inotifywait）：落地即检，命中按当前处置动作隔离/告警"
	})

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
				waitErr := cmd.Wait()
				msg := inotifyExitMessage(waitErr, stderr.String())
				rtSet(func(s *RealtimeStatus) {
					s.Running, s.Queued = false, 0
					s.LastError = msg
					s.Message = msg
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
	yr, ynote := ResolveYara(cfg.AV.ScanYara, p.StateDir, cfg.AV.YaraRulesDirs)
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
	now := time.Now()
	rtSet(func(s *RealtimeStatus) {
		s.Scanned += len(batch)
		s.Hits += len(rep.Hits)
		s.LastScan = now
		if len(rep.Hits) > 0 {
			s.LastHit = now
		}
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
		return "未启用：在管理台「扫描与防护 → 实时监控」打开（约 2 秒生效，无需重启 secopsd）"
	}
	if !st.Available {
		return "缺少 inotify-tools：apt install inotify-tools / dnf install inotify-tools（装好后自动开始，无需重启）"
	}
	dirs := len(st.Dirs)
	line := fmt.Sprintf("监控 %d 个目录，队列 %d，已送检 %d 个文件", dirs, st.Queued, st.Scanned)
	if !st.LastHit.IsZero() {
		line += "，最近命中 " + st.LastHit.Format("2006-01-02 15:04:05")
	}
	return line
}
