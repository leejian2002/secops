package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"secops/internal/av"
	"secops/internal/f2b"
	"secops/internal/rdns"
	"secops/internal/scanwatch"
)

// cmdScanWatch 有两个入口：
//
//	status / list  查看 secopsd 常驻识别的运行态与近期可疑 IP（读同一批落盘文件）；
//	其它参数       手工回放一份 access log（C 批 MVP 行为：只输出事件，不写防火墙）。
func cmdScanWatch(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "status":
			return scanWatchStatus(args[1:])
		case "list":
			return scanWatchList(args[1:])
		case "run":
			args = args[1:]
		}
	}
	return scanWatchReplay(args)
}

// scanWatchStatus 打印配置 + daemon 写下的运行态；两者来自同一份文件，不另算。
func scanWatchStatus(args []string) int {
	fs, cp, root := newFS("scanwatch status")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	sw := b.cfg.ScanWatch
	stateDir := b.p.StateDir

	st, stErr := scanwatch.LoadStatus(scanwatch.StatusPath(stateDir))
	store, evErr := scanwatch.LoadEventStore(scanwatch.EventStorePath(stateDir))
	ign, igErr := scanwatch.LoadIgnoreList(scanwatch.IgnoreListPath(stateDir))

	out := map[string]any{
		"enabled":          sw.Enabled,
		"logs":             sw.Logs,
		"log_format":       sw.LogFormat,
		"poll_seconds":     sw.PollSeconds,
		"window_seconds":   sw.WindowSeconds,
		"min_requests":     sw.MinRequests,
		"error_ratio":      sw.ErrorRatio,
		"rhythm_cv":        sw.RhythmCV,
		"cooldown_minutes": sw.CooldownMinutes,
		"rdns":             sw.RDNS,
		"read_gzip":        sw.ReadGzip,
		"alert_channels":   av.AlertChannels(b.cfg),
		"paths": map[string]string{
			"status": scanwatch.StatusPath(stateDir),
			"events": scanwatch.EventStorePath(stateDir),
			"window": scanwatch.StateFilePath(stateDir),
			"ignore": scanwatch.IgnoreListPath(stateDir),
		},
	}
	if stErr != nil {
		out["status_error"] = stErr.Error()
	} else {
		out["status"] = st
		// daemon 状态文件比配置旧很多时，说明 secopsd 没在跑（或刚被打开）。
		if !st.UpdatedAt.IsZero() {
			out["status_age_seconds"] = int(time.Since(st.UpdatedAt).Seconds())
		}
	}
	if evErr != nil {
		out["events_error"] = evErr.Error()
	} else {
		out["events_total"] = store.Total
		out["events_kept"] = len(store.Events)
	}
	if igErr != nil {
		out["ignore_error"] = igErr.Error()
	} else {
		out["ignored"] = len(ign.IPs)
	}
	printJSON(out)
	if sw.Enabled && (stErr != nil || st == nil || !st.Enabled) {
		fmt.Fprintln(os.Stderr, "提示: 配置已开启，但 daemon 运行态显示未采集——确认 secopsd 在运行，且日志路径存在")
		return 1
	}
	return 0
}

// scanWatchList 打印近期可疑事件（新的在前）；ignored 标记来自忽略名单。
func scanWatchList(args []string) int {
	fs, cp, root := newFS("scanwatch list")
	n := fs.Int("n", 20, "显示最近 N 条（1..300）")
	all := fs.Bool("all", false, "包含已忽略的 IP")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *n < 1 {
		*n = 20
	}
	if *n > 300 {
		*n = 300
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	store, err := scanwatch.LoadEventStore(scanwatch.EventStorePath(b.p.StateDir))
	if err != nil {
		return die(err)
	}
	ign, err := scanwatch.LoadIgnoreList(scanwatch.IgnoreListPath(b.p.StateDir))
	if err != nil {
		return die(err)
	}
	type row struct {
		DetectedAt time.Time `json:"detected_at"`
		Kind       string    `json:"kind"`
		IP         string    `json:"ip"`
		IPMasked   string    `json:"ip_masked"`
		Total      int       `json:"total"`
		ErrorRatio float64   `json:"error_ratio"`
		CV         *float64  `json:"interval_cv,omitempty"`
		Trust      string    `json:"trust,omitempty"`
		WindowEnd  time.Time `json:"window_end"`
		Ignored    bool      `json:"ignored"`
	}
	rows := []row{}
	for _, rec := range store.Recent(*n) {
		ig := ign.Contains(rec.IP)
		if ig && !*all {
			continue
		}
		rows = append(rows, row{
			DetectedAt: rec.DetectedAt, Kind: rec.Kind, IP: rec.IP,
			IPMasked: f2b.MaskIP(rec.IP), Total: rec.Total, ErrorRatio: rec.ErrorRatio,
			CV: rec.CV, Trust: rec.Trust, WindowEnd: rec.WindowEnd, Ignored: ig,
		})
	}
	printJSON(map[string]any{"total_detected": store.Total, "shown": len(rows), "events": rows})
	return 0
}

// scanWatchReplay 是手工回放：只读日志、只输出事件，不改防火墙。
func scanWatchReplay(args []string) int {
	fs := flag.NewFlagSet("scanwatch", flag.ContinueOnError)
	logPath := fs.String("log", "/var/log/nginx/access.secops.log", "access log 路径（log_format secops）")
	statePath := fs.String("state", "", "offset 状态文件；为空时用 <log>.secops-offset.json")
	follow := fs.Bool("follow", false, "持续跟踪（默认只读一轮）")
	interval := fs.Duration("interval", 5*time.Second, "--follow 的轮询间隔")
	useRDNS := fs.Bool("rdns", false, "对事件 IP 做 rDNS 正反查（只标注，不封禁）")
	window := fs.Duration("window", 5*time.Minute, "滑窗长度")
	minReq := fs.Int("min-requests", 30, "请求总量阈值（严格大于）")
	ratio := fs.Float64("error-ratio", 0.8, "4xx+5xx 占比阈值（严格大于）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *statePath == "" {
		*statePath = *logPath + ".secops-offset.json"
	}

	w := scanwatch.New(scanwatch.Config{Window: *window, MinRequests: *minReq, ErrorRatio: *ratio})
	tl := scanwatch.NewTailer(*logPath, *statePath)
	var verifier *rdns.Verifier
	if *useRDNS {
		verifier = rdns.New(nil, 2*time.Second)
	}

	round := func() int {
		lines, err := tl.Poll()
		if err != nil {
			fmt.Fprintf(os.Stderr, "读取日志失败: %v\n", err)
			return 1
		}
		for _, raw := range lines {
			l, ok := scanwatch.ParseLine(raw)
			if !ok {
				continue
			}
			for _, ev := range w.Add(l) {
				if verifier == nil {
					printJSON(ev)
					continue
				}
				vd := verifier.Verify(context.Background(), ev.IP)
				printJSON(map[string]any{
					"event": ev,
					"rdns":  vd,
					// mismatch 只降权：UA 声称是爬虫但正反查对不上，交给人判断，不自动封。
					"trust": vd.Trust(ev.UA),
				})
			}
		}
		return 0
	}
	if !*follow {
		return round()
	}
	for {
		if rc := round(); rc != 0 {
			return rc
		}
		time.Sleep(*interval)
	}
}

// cmdRDNS 单独验证一个 IP 的爬虫身份，便于上线前核对 CDN/搜索爬虫网段。
func cmdRDNS(args []string) int {
	fs := flag.NewFlagSet("rdns", flag.ContinueOnError)
	ua := fs.String("ua", "", "UA；用于判断\"声称\"与\"验证\"是否一致")
	timeout := fs.Duration("timeout", 2*time.Second, "解析超时")
	// 支持 `rdns <ip> --ua X`：flag 包遇到位置参数就停止解析，先把 IP 摘出来。
	var pos []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pos, args = args[:1], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(pos) == 0 && fs.NArg() == 1 {
		pos = fs.Args()
	}
	if len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "用法: secops rdns <ip> [--ua UA] [--timeout 2s]")
		return 2
	}
	vd := rdns.New(nil, *timeout).Verify(context.Background(), pos[0])
	printJSON(map[string]any{"verdict": vd, "trust": vd.Trust(*ua)})
	return 0
}
