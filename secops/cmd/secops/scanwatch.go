package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"secops/internal/rdns"
	"secops/internal/scanwatch"
)

// cmdScanWatch 是 C 批 MVP 的入口：只读 access log、只输出可疑事件，不改防火墙。
func cmdScanWatch(args []string) int {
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
