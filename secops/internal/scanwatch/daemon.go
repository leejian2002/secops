// daemon.go 是 scanwatch 的常驻入口：由 secopsd 在启动时拉起。
//
// 职责边界（与 C 批 CLI MVP 一致，且刻意不变）：
//   - 只读 nginx access log，只产出"可疑事件"；
//   - 不写 nft、不调 fail2ban、不改任何策略；"加白"必须由人在管理台走
//     既有策略接口 + 60 秒确认窗口；
//   - 事件落审计（IP 脱敏）+ 走既有告警通道；告警失败只记审计，不影响采集。
//
// 与 CLI 的关系：CLI 读同一批落盘文件（scanwatch-status.json / scanwatch-events.json），
// 不再另外维护一份"守护进程才知道"的状态。
package scanwatch

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/av"
	"secops/internal/config"
	"secops/internal/f2b"
	"secops/internal/rdns"
	"secops/internal/report"
)

// settings 是 daemon 每轮实际使用的参数（从 config.ScanWatch 归一化而来）。
//
// 归一化在 daemon 侧再做一遍，是为了 Web 保存后立刻生效：管理台写的是
// 内存里的 *config.Config，而配置校验只发生在保存时，这里再兜一次零值，
// 避免"刚打开开关、还没跑过 Validate"的一瞬间用 0 值轮询。
type settings struct {
	Logs        []string
	LogFormat   string
	Poll        time.Duration
	Window      time.Duration
	MinRequests int
	ErrorRatio  float64
	RhythmCV    float64
	Cooldown    time.Duration
	RDNS        bool
	ReadGzip    bool
}

func settingsFrom(cfg *config.Config) settings {
	sw := cfg.ScanWatch
	s := settings{
		Logs:        append([]string(nil), sw.Logs...),
		LogFormat:   sw.LogFormat,
		Poll:        time.Duration(sw.PollSeconds) * time.Second,
		Window:      time.Duration(sw.WindowSeconds) * time.Second,
		MinRequests: sw.MinRequests,
		ErrorRatio:  sw.ErrorRatio,
		RhythmCV:    sw.RhythmCV,
		Cooldown:    time.Duration(sw.CooldownMinutes) * time.Minute,
		RDNS:        sw.RDNS,
		ReadGzip:    sw.ReadGzip,
	}
	if s.Poll <= 0 {
		s.Poll = 10 * time.Second
	}
	if s.Window <= 0 {
		s.Window = 5 * time.Minute
	}
	if s.MinRequests <= 0 {
		s.MinRequests = 30
	}
	if s.ErrorRatio <= 0 {
		s.ErrorRatio = 0.8
	}
	if s.RhythmCV <= 0 {
		s.RhythmCV = 0.25
	}
	if s.Cooldown <= 0 {
		s.Cooldown = 30 * time.Minute
	}
	if len(s.Logs) == 0 {
		s.Logs = []string{"/var/log/nginx/access.secops.log"}
	}
	return s
}

type daemon struct {
	cfg *config.Config
	p   config.Paths
	lg  *audit.Log

	snap     settings
	haveSnap bool

	w        *Watcher
	tailers  map[string]*Tailer
	verifier *rdns.Verifier

	events *EventStore
	ignore *IgnoreList
	// whitelist 是防火墙允许名单：已加白的 IP 不产生 scanwatch 事件（每轮重读，
	// 与 ignore 名单一致，管理台点"加白名单"后下一轮即生效）。
	whitelist *Whitelist

	parsed   int64
	unparsed int64
	lines    map[string]int64
	// rotated 记录每个日志源累计从 .gz 里读了多少行（状态页展示用）。
	rotated map[string]int

	lastCheckpoint time.Time
	pausedSaved    bool
}

// Watch 是 secopsd 的后台循环。stop 为 nil 表示不主动退出。
//
// 不因为"当前未启用"而退出：开关可以在管理台随时打开，循环退出后就再也不会回来。
func Watch(cfg *config.Config, p config.Paths, lg *audit.Log, stop <-chan struct{}) {
	d := &daemon{cfg: cfg, p: p, lg: lg, tailers: map[string]*Tailer{}, lines: map[string]int64{}, rotated: map[string]int{}}
	d.events, _ = LoadEventStore(EventStorePath(p.StateDir))
	if d.events == nil {
		d.events = &EventStore{Version: 1}
	}
	d.ignore, _ = LoadIgnoreList(IgnoreListPath(p.StateDir))
	if d.ignore == nil {
		d.ignore = &IgnoreList{Version: 1}
	}
	d.whitelist = LoadWhitelist(p.PolicyDir)
	for {
		if !cfg.ScanWatch.Enabled {
			d.pause()
			if waitStop(stop, 10*time.Second) {
				return
			}
			continue
		}
		d.pausedSaved = false
		d.sync(settingsFrom(cfg))
		d.pollOnce()
		if waitStop(stop, d.snap.Poll) {
			d.checkpoint()
			d.savePausedStatus()
			return
		}
	}
}

// pause 停掉采集时把窗口状态落盘，保证"关掉再打开"也能接着算。
func (d *daemon) pause() {
	d.checkpoint()
	d.savePausedStatus()
}

// savePausedStatus 把运行态标成"未采集"（只在状态变化时写一次，避免每 10 秒重写）。
func (d *daemon) savePausedStatus() {
	if d.pausedSaved {
		return
	}
	st := &Status{UpdatedAt: time.Now().UTC(), Enabled: false, TotalDetected: d.events.Total}
	_ = st.Save(StatusPath(d.p.StateDir))
	d.pausedSaved = true
}

// sync 让内存里的 watcher / tailer 与当前配置一致。
func (d *daemon) sync(sw settings) {
	now := time.Now()
	if d.w == nil || !d.haveSnap || !reflect.DeepEqual(d.snap, sw) {
		var st State
		if d.w != nil {
			// 阈值/日志源改了：把当前窗口带过去，别让改一次配置就等于清空统计。
			st = d.w.Snapshot(now)
		} else if s, err := LoadStateFile(StateFilePath(d.p.StateDir)); err == nil {
			st = s
		}
		w := New(Config{
			Window:      sw.Window,
			MinRequests: sw.MinRequests,
			ErrorRatio:  sw.ErrorRatio,
			RhythmCV:    sw.RhythmCV,
			Cooldown:    sw.Cooldown,
		})
		w.Restore(st, now)
		d.w = w
		d.snap = sw
		d.haveSnap = true
	}
	if sw.RDNS && d.verifier == nil {
		d.verifier = rdns.New(nil, 2*time.Second)
	}
	for _, path := range sw.Logs {
		tl := d.tailers[path]
		if tl == nil {
			tl = NewTailer(path, OffsetPath(d.p.StateDir, path))
			d.tailers[path] = tl
		}
		tl.EnableGzip(sw.ReadGzip)
	}
	for path := range d.tailers {
		if !containsStr(sw.Logs, path) {
			delete(d.tailers, path)
			delete(d.lines, path)
			delete(d.rotated, path)
		}
	}
}

// pollOnce 读一轮所有日志源，产出事件 → 落库 → 审计 → 告警。
func (d *daemon) pollOnce() {
	now := time.Now()
	sw := d.snap
	// 忽略名单每轮重读：Web 上点"忽略"后立刻生效，不需要重启 daemon。
	if l, err := LoadIgnoreList(IgnoreListPath(d.p.StateDir)); err == nil {
		d.ignore = l
	}
	// 白名单每轮重读：Web 上点"加白名单"后立刻生效，不产生新事件。
	d.whitelist = LoadWhitelist(d.p.PolicyDir)

	st := &Status{
		UpdatedAt:     now.UTC(),
		Enabled:       true,
		PollSeconds:   int(sw.Poll.Seconds()),
		TotalDetected: d.events.Total,
	}
	var recs []Record
	for _, path := range sw.Logs {
		tl := d.tailers[path]
		if tl == nil {
			continue
		}
		ss := SourceStatus{Path: path, Offset: tl.Offset()}
		lines, err := tl.Poll()
		if err != nil {
			ss.LastError = err.Error()
			st.LastError = path + ": " + err.Error()
		}
		if sw.ReadGzip {
			rot, rerr := tl.PollRotated()
			switch {
			case rerr != nil:
				if ss.LastError == "" {
					ss.LastError = rerr.Error()
				}
			default:
				lines = append(lines, rot...)
				d.rotated[path] += len(rot)
			}
		}
		ss.LastReadAt = now.UTC()
		for _, raw := range lines {
			l, ok := ParseLine(raw)
			if !ok {
				d.unparsed++
				continue
			}
			d.parsed++
			d.lines[path]++
			for _, ev := range d.w.Add(l) {
				// 忽略名单 = 不告警但 IP 仍可疑；白名单 = IP 已受信任，不产出事件。
				if d.ignore.Contains(ev.IP) || d.whitelist.Contains(ev.IP) {
					continue
				}
				rec := Record{Event: ev, DetectedAt: now.UTC()}
				if d.verifier != nil {
					vd := d.verifier.Verify(context.Background(), ev.IP)
					rec.Trust = vd.Trust(ev.UA)
					rec.RDNSReason = vd.Reason
				}
				recs = append(recs, rec)
			}
		}
		ss.Lines = d.lines[path]
		ss.RotatedLines = d.rotated[path]
		ss.Size = tl.FileSize()
		ss.Offset = tl.Offset()
		st.Sources = append(st.Sources, ss)
	}
	st.ParsedLines = d.parsed
	st.UnparsedLines = d.unparsed
	st.TrackedIPs = d.w.TrackedIPs()

	if len(recs) > 0 {
		d.events.Add(recs, now)
		st.TotalDetected = d.events.Total
		if err := d.events.Save(EventStorePath(d.p.StateDir)); err != nil {
			d.audit("scanwatch.state", "events", "error", map[string]any{"error": err.Error()})
		}
		for _, rec := range recs {
			d.auditDetect(rec)
		}
		d.alert(recs)
	}
	_ = st.Save(StatusPath(d.p.StateDir))

	// 有事件就立刻落窗口快照；否则每 60 秒一次，兼顾"重启不丢"与磁盘写入量。
	if len(recs) > 0 || now.Sub(d.lastCheckpoint) >= 60*time.Second {
		d.checkpoint()
	}
}

// checkpoint 把滑窗状态写盘。
func (d *daemon) checkpoint() {
	now := time.Now()
	if d.w != nil {
		if err := SaveStateFile(StateFilePath(d.p.StateDir), d.w.Snapshot(now)); err != nil {
			d.audit("scanwatch.state", "window", "error", map[string]any{"error": err.Error()})
		}
	}
	d.lastCheckpoint = now
}

func (d *daemon) auditDetect(rec Record) {
	// ip 保留原始 IP：target 已脱敏，日报/周报统计需按原始 IP 匹配忽略名单，
	// 否则用户忽略某 IP 后仍会在报告里看到它。
	detail := map[string]any{
		"kind":         rec.Kind,
		"ip":           rec.IP,
		"total":        rec.Total,
		"status_2xx":   rec.Status2xx,
		"status_3xx":   rec.Status3xx,
		"status_4xx":   rec.Status4xx,
		"status_5xx":   rec.Status5xx,
		"error_ratio":  rec.ErrorRatio,
		"window_start": rec.WindowStart.Format(time.RFC3339),
		"window_end":   rec.WindowEnd.Format(time.RFC3339),
	}
	if rec.UA != "" {
		detail["ua"] = truncate(rec.UA, 120)
	}
	if rec.CV != nil {
		detail["interval_cv"] = *rec.CV
		detail["interval_samples"] = rec.Samples
	}
	if rec.Trust != "" {
		detail["trust"] = rec.Trust
	}
	d.audit("scanwatch.detect", f2b.MaskIP(rec.IP), "ok", detail)
}

// alert 把本轮事件合成一条告警，走与病毒告警、日报相同的通道实现。
func (d *daemon) alert(recs []Record) {
	chs := av.AlertChannels(d.cfg)
	if len(chs) == 0 {
		d.audit("scanwatch.alert", "scanwatch", "skip", map[string]any{
			"events": len(recs),
			"reason": "未配置告警通道（notify.webhook / notify.smtp_host+to 均为空）",
		})
		return
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown"
	}
	subject := fmt.Sprintf("[secops] 可疑扫描告警：%s 检出 %d 个来源", host, len(recs))
	res := report.Deliver(d.cfg,
		report.Schedule{Channels: chs, Recipients: d.cfg.Notify.To},
		report.Delivery{Kind: report.Kind("alert"), Subject: subject, Markdown: alertBody(host, recs)})
	detail := map[string]any{"events": len(recs), "channels": res.Channels}
	result := "ok"
	if res.Error != "" {
		detail["error"] = res.Error
	}
	if res.Result == "error" {
		result = "error"
	}
	d.audit("scanwatch.alert", "scanwatch", result, detail)
}

func alertBody(host string, recs []Record) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# secops 可疑扫描告警\n\n")
	fmt.Fprintf(&b, "- 主机: %s\n", host)
	fmt.Fprintf(&b, "- 时间: %s\n", time.Now().Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintf(&b, "- 本次检出: %d 个来源（同一 IP 同类事件在静默期内只报一次）\n", len(recs))
	fmt.Fprintf(&b, "\n> 本告警只做通报：secops 没有写防火墙、也没有调用 fail2ban。\n")
	fmt.Fprintf(&b, "> 确认误报可在管理台点「忽略」；要封禁请走白/黑名单的 60 秒确认流程。\n\n")
	b.WriteString("| 时间 | 来源 IP | 类型 | 请求量 | 4xx/5xx 占比 | 间隔 CV | rDNS |\n")
	b.WriteString("|---|---|---|---|---|---|---|\n")
	for _, r := range recs {
		cv := "-"
		if r.CV != nil {
			cv = fmt.Sprintf("%.3f", *r.CV)
		}
		trust := r.Trust
		if trust == "" {
			trust = "未开启"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %.1f%% | %s | %s |\n",
			r.WindowEnd.Format("01-02 15:04:05"), f2b.MaskIP(r.IP), r.Kind,
			r.Total, r.ErrorRatio*100, cv, trust)
	}
	b.WriteString("\n---\n详情见审计 `scanwatch.detect`（IP 已脱敏）与管理台「需要处理 → 近期可疑 IP」。\n")
	return b.String()
}

func (d *daemon) audit(action, target, result string, detail map[string]any) {
	if d.lg == nil {
		return
	}
	d.lg.Append(audit.Entry{Actor: "scanwatch", Action: action, Target: target, Result: result, Detail: detail})
}

func waitStop(stop <-chan struct{}, d time.Duration) bool {
	if stop == nil {
		time.Sleep(d)
		return false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stop:
		return true
	case <-t.C:
		return false
	}
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
