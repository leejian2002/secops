// daemon.go 是 netwatch 的常驻入口：由 secopsd 在启动时拉起。
//
// 职责边界（与 scanwatch 一致，且刻意不变）：
//   - 只读 conntrack / nft 日志，只产出"端口扫描"可疑事件；
//   - 不写 nft、不调 fail2ban、不改任何策略；
//   - 事件落审计（IP 脱敏）+ 走既有告警通道；告警失败只记审计，不影响采集。
package netwatch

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
	"secops/internal/scanwatch"
)

// settings 是 daemon 每轮实际使用的参数（从 config.NetWatch 归一化而来）。
type settings struct {
	Source        string
	NftLogPath    string
	ConntrackPath string
	Poll          time.Duration
	Window        time.Duration
	MinPorts      int
	MinConns      int
	Proto         string
	Cooldown      time.Duration
	RDNS          bool
	ReadGzip      bool
}

func settingsFrom(cfg *config.Config) settings {
	nw := cfg.NetWatch
	s := settings{
		Source:        nw.Source,
		NftLogPath:    nw.NftLogPath,
		ConntrackPath: nw.ConntrackPath,
		Poll:          time.Duration(nw.PollSeconds) * time.Second,
		Window:        time.Duration(nw.WindowSeconds) * time.Second,
		MinPorts:      nw.MinPorts,
		MinConns:      nw.MinConns,
		Proto:         nw.Proto,
		Cooldown:      time.Duration(nw.CooldownMinutes) * time.Minute,
		RDNS:          nw.RDNS,
		ReadGzip:      nw.ReadGzip,
	}
	if s.Poll <= 0 {
		s.Poll = 10 * time.Second
	}
	if s.Window <= 0 {
		s.Window = 5 * time.Minute
	}
	if s.MinPorts <= 0 {
		s.MinPorts = 20
	}
	if s.MinConns <= 0 {
		s.MinConns = 30
	}
	if s.Proto == "" {
		s.Proto = "tcp"
	}
	if s.Cooldown <= 0 {
		s.Cooldown = 30 * time.Minute
	}
	if s.Source == "" {
		s.Source = "conntrack"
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
	source   Source
	verifier *rdns.Verifier
	procs    *procResolver // 本机进程归属解析（/proc）

	events    *EventStore
	ignore    *scanwatch.IgnoreList
	whitelist *scanwatch.Whitelist

	samples     int64
	unparsed    int64
	srcSamples  map[string]int64
	srcUnparsed map[string]int64

	lastCheckpoint time.Time
	pausedSaved    bool
}

// Watch 是 secopsd 的后台循环。stop 为 nil 表示不主动退出。
func Watch(cfg *config.Config, p config.Paths, lg *audit.Log, stop <-chan struct{}) {
	d := &daemon{
		cfg: cfg, p: p, lg: lg,
		srcSamples:  map[string]int64{},
		srcUnparsed: map[string]int64{},
		procs:       NewProcResolver(0),
	}
	d.events, _ = LoadEventStore(EventStorePath(p.StateDir))
	if d.events == nil {
		d.events = &EventStore{Version: 1}
	}
	d.ignore, _ = scanwatch.LoadIgnoreList(scanwatch.IgnoreListPath(p.StateDir))
	if d.ignore == nil {
		d.ignore = &scanwatch.IgnoreList{Version: 1}
	}
	d.whitelist = scanwatch.LoadWhitelist(p.PolicyDir)
	for {
		if !cfg.NetWatch.Enabled {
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

func (d *daemon) pause() {
	d.checkpoint()
	d.savePausedStatus()
}

func (d *daemon) savePausedStatus() {
	if d.pausedSaved {
		return
	}
	st := &Status{UpdatedAt: time.Now().UTC(), Enabled: false, TotalDetected: d.events.Total}
	_ = st.Save(StatusPath(d.p.StateDir))
	d.pausedSaved = true
}

// sync 让内存里的 watcher / source 与当前配置一致。
func (d *daemon) sync(nw settings) {
	now := time.Now()
	if d.w == nil || !d.haveSnap || !reflect.DeepEqual(d.snap, nw) {
		var st State
		if d.w != nil {
			st = d.w.Snapshot(now)
		} else if s, err := LoadStateFile(StateFilePath(d.p.StateDir)); err == nil {
			st = s
		}
		w := New(Config{
			Window:   nw.Window,
			MinPorts: nw.MinPorts,
			MinConns: nw.MinConns,
			Proto:    nw.Proto,
			Cooldown: nw.Cooldown,
		})
		w.Restore(st, now)
		d.w = w
		d.snap = nw
		d.haveSnap = true
	}
	if nw.RDNS && d.verifier == nil {
		d.verifier = rdns.New(nil, 2*time.Second)
	}

	// 数据源切换：配置改了就重建采集器。
	var want Source
	switch nw.Source {
	case "conntrack":
		want = NewConntrackSource(nw.ConntrackPath)
	case "nft-log":
		src := NewNftLogSource(nw.NftLogPath, "")
		if nw.ReadGzip {
			src.(*nftLogSource).EnableGzip(true)
		}
		want = src
	}
	if want != nil && (d.source == nil || d.source.Name() != want.Name()) {
		if d.source != nil {
			_ = d.source.Close()
		}
		d.source = want
	}
}

// pollOnce 读一轮数据源，产出事件 → 落库 → 审计 → 告警。
func (d *daemon) pollOnce() {
	now := time.Now()
	nw := d.snap

	// 忽略名单 / 白名单每轮重读，管理台改动立刻生效。
	if l, err := scanwatch.LoadIgnoreList(scanwatch.IgnoreListPath(d.p.StateDir)); err == nil {
		d.ignore = l
	}
	d.whitelist = scanwatch.LoadWhitelist(d.p.PolicyDir)

	st := &Status{
		UpdatedAt:     now.UTC(),
		Enabled:       true,
		Source:        nw.Source,
		PollSeconds:   int(nw.Poll.Seconds()),
		TotalDetected: d.events.Total,
	}

	if d.source == nil {
		st.LastError = "数据源未初始化"
		_ = st.Save(StatusPath(d.p.StateDir))
		return
	}

	conns, err := d.source.Poll()
	ss := SourceStatus{Name: d.source.Name(), LastReadAt: now.UTC()}
	if err != nil {
		ss.LastError = err.Error()
		st.LastError = err.Error()
	}
	ss.Samples = int64(len(conns))
	d.srcSamples[d.source.Name()] += ss.Samples
	d.samples += ss.Samples

	var recs []Record
	for _, c := range conns {
		if c.Proc.PID == 0 {
			if p, ok := d.procs.Resolve(c); ok {
				c.Proc = p
			}
		}
		for _, ev := range d.w.Add(c) {
			if d.ignore.Contains(ev.IP) || d.whitelist.Contains(ev.IP) {
				continue
			}
			rec := Record{Event: ev, DetectedAt: now.UTC()}
			if d.verifier != nil {
				vd := d.verifier.Verify(context.Background(), ev.IP)
				rec.Trust = vd.Trust("")
				rec.RDNSReason = vd.Reason
			}
			recs = append(recs, rec)
		}
	}
	st.Sources = append(st.Sources, ss)
	st.Samples = d.samples
	st.UnparsedLines = d.unparsed
	st.TrackedIPs = d.w.TrackedIPs()

	if len(recs) > 0 {
		d.events.Add(recs, now)
		st.TotalDetected = d.events.Total
		if err := d.events.Save(EventStorePath(d.p.StateDir)); err != nil {
			d.audit("netwatch.state", "events", "error", map[string]any{"error": err.Error()})
		}
		for _, rec := range recs {
			d.auditDetect(rec)
		}
		d.alert(recs)
	}
	_ = st.Save(StatusPath(d.p.StateDir))

	if len(recs) > 0 || now.Sub(d.lastCheckpoint) >= 60*time.Second {
		d.checkpoint()
	}
}

func (d *daemon) checkpoint() {
	now := time.Now()
	if d.w != nil {
		if err := SaveStateFile(StateFilePath(d.p.StateDir), d.w.Snapshot(now)); err != nil {
			d.audit("netwatch.state", "window", "error", map[string]any{"error": err.Error()})
		}
	}
	d.lastCheckpoint = now
}

func (d *daemon) auditDetect(rec Record) {
	// ip 保留原始 IP：target 已脱敏，日报统计需按原始 IP 匹配忽略名单。
	detail := map[string]any{
		"kind":             rec.Kind,
		"ip":               rec.IP,
		"total_conns":      rec.TotalConns,
		"distinct_ports":   rec.DistinctPorts,
		"distinct_targets": rec.DistinctTargets,
		"port_span":        rec.PortSpan,
		"entropy":          rec.Entropy,
		"proto":            rec.Proto,
		"window_start":     rec.WindowStart.Format(time.RFC3339),
		"window_end":       rec.WindowEnd.Format(time.RFC3339),
	}
	if len(rec.Procs) > 0 {
		detail["procs"] = rec.Procs
	}
	if rec.Trust != "" {
		detail["trust"] = rec.Trust
	}
	d.audit("netwatch.detect", f2b.MaskIP(rec.IP), "ok", detail)
}

func (d *daemon) alert(recs []Record) {
	chs := av.AlertChannels(d.cfg)
	if len(chs) == 0 {
		d.audit("netwatch.alert", "netwatch", "skip", map[string]any{
			"events": len(recs),
			"reason": "未配置告警通道（notify.webhook / notify.smtp_host+to 均为空）",
		})
		return
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown"
	}
	subject := fmt.Sprintf("[secops] 端口扫描告警：%s 检出 %d 个来源", host, len(recs))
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
	d.audit("netwatch.alert", "netwatch", result, detail)
}

func alertBody(host string, recs []Record) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# secops 端口扫描告警\n\n")
	fmt.Fprintf(&b, "- 主机: %s\n", host)
	fmt.Fprintf(&b, "- 时间: %s\n", time.Now().Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintf(&b, "- 本次检出: %d 个来源（同一 IP 在静默期内只报一次）\n", len(recs))
	fmt.Fprintf(&b, "\n> 本告警只做通报：secops 没有写防火墙、也没有调用 fail2ban。\n")
	fmt.Fprintf(&b, "> 确认误报可在管理台点「忽略」；要封禁请走白/黑名单的 60 秒确认流程。\n\n")
	b.WriteString("| 时间 | 来源 IP | 协议 | 连接数 | 不同端口 | 目标数 | 端口跨度 | 进程 | rDNS |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range recs {
		trust := r.Trust
		if trust == "" {
			trust = "未开启"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %d | %d | %d | %s | %s |\n",
			r.WindowEnd.Format("01-02 15:04:05"), f2b.MaskIP(r.IP), r.Proto,
			r.TotalConns, r.DistinctPorts, r.DistinctTargets, r.PortSpan, formatProcs(r.Procs), trust)
	}
	b.WriteString("\n---\n详情见审计 `netwatch.detect`（IP 已脱敏）与管理台「网络层扫描」。\n")
	return b.String()
}

// formatProcs 把进程列表格式化成告警表格里的字符串。
func formatProcs(procs []ProcInfo) string {
	if len(procs) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(procs))
	for _, p := range procs {
		parts = append(parts, fmt.Sprintf("%s(%d)", p.Name, p.PID))
	}
	return strings.Join(parts, ",")
}

func (d *daemon) audit(action, target, result string, detail map[string]any) {
	if d.lg == nil {
		return
	}
	d.lg.Append(audit.Entry{Actor: "netwatch", Action: action, Target: target, Result: result, Detail: detail})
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
