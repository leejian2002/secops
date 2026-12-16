package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"secops/internal/nginxlog"
)

// cmdNginxLog 是部署流程里的一步：让 nginx 产出 access.secops.log。
//
// 幂等：重复执行只会在"还没有"时补配置；没有 nginx 就跳过并说明；
// 改前备份、nginx -t 通过才 reload，校验失败自动回滚。
func cmdNginxLog(args []string) int {
	fs := flag.NewFlagSet("nginx-log", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	conf := fs.String("nginx-conf", nginxlog.DefaultConfPath, "nginx 主配置路径")
	logPath := fs.String("log-path", nginxlog.DefaultLogPath, "secops access log 路径（scanwatch 默认读它）")
	format := fs.String("format", nginxlog.DefaultFormatName, "log_format 名称")
	trapLog := fs.String("trap-log-path", nginxlog.DefaultTrapLogPath, "蜜罐日志路径（nginx-secops-trap 读它）")
	noTrap := fs.Bool("no-trap", false, "不注入蜜罐 location（只接访问日志）")
	logrotateDir := fs.String("logrotate-dir", nginxlog.DefaultLogrotateDir, "logrotate 片段目录（置 - 表示不写）")
	dry := fs.Bool("dry-run", false, "只打印将做的改动，不写文件")
	noReload := fs.Bool("no-reload", false, "只写配置并校验，不 reload")
	asJSON := fs.Bool("json", false, "以 JSON 输出")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	res, err := nginxlog.Apply(nginxlog.Options{
		ConfPath:     *conf,
		LogPath:      *logPath,
		FormatName:   *format,
		TrapLogPath:  *trapLog,
		NoTrap:       *noTrap,
		LogrotateDir: *logrotateDir,
		DryRun:       *dry,
		NoReload:     *noReload,
	})
	if *asJSON {
		out := map[string]any{"result": res}
		if err != nil {
			out["error"] = err.Error()
		}
		printJSON(out)
		if err != nil {
			return 1
		}
		return 0
	}
	reportNginxLog(res)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[secops][nginx] 失败：%v\n", err)
		return 1
	}
	return 0
}

// reportNginxLog 把结果打成安装日志里一眼能看懂的行。
func reportNginxLog(res nginxlog.Result) {
	switch res.Status {
	case "skipped":
		fmt.Printf("[secops][nginx] 跳过：%s\n", res.Reason)
	case "unchanged":
		where := res.ConfFile
		if where == "" {
			where = "nginx"
		}
		fmt.Printf("[secops][nginx] 无需改动：%s 已经有等价的 log_format/access_log（重复执行不会重复追加）\n", where)
		// 配置已经等价，但日志文件/logrotate 可能是这次才补上的，仍要如实报出来。
		reportArtifacts(res)
	case "dry-run":
		fmt.Printf("[secops][nginx] 演练（--dry-run），将做以下改动：\n")
		if res.ConfFile != "" && res.ConfFileAction != "none" {
			fmt.Printf("  %s：%s\n", res.ConfFile, actionText(res.ConfFileAction))
		}
		for _, f := range res.ServerFiles {
			fmt.Printf("  %s：追加一行 access_log %s\n", f, res.LogPath)
		}
		if len(res.TrapFiles) > 0 {
			fmt.Printf("  %s：追加蜜罐 location（%s）\n", joinBrief(res.TrapFiles), res.TrapLogPath)
		}
	case "applied":
		if res.ConfFile != "" && res.ConfFileAction != "none" {
			fmt.Printf("[secops][nginx] http 上下文：%s（%s）\n", res.ConfFile, actionText(res.ConfFileAction))
		}
		if len(res.ServerFiles) > 0 {
			fmt.Printf("[secops][nginx] server 块追加 access_log：%d 个文件（%s）\n",
				len(res.ServerFiles), joinBrief(res.ServerFiles))
		}
		reportTrap(res)
		reportArtifacts(res)
		if res.Validated {
			fmt.Printf("[secops][nginx] nginx -t 通过")
			if res.Reloaded {
				fmt.Printf("，已 reload")
			} else if !res.Running {
				fmt.Printf("；nginx 当前未运行，下次启动自动生效")
			} else {
				fmt.Printf("；按要求未 reload")
			}
			fmt.Println()
		}
		fmt.Printf("[secops][nginx] 日志：%s（与原有 access.log 并行写，原日志不受影响）\n", res.LogPath)
	}
	for _, b := range res.Backups {
		fmt.Printf("[secops][nginx] 备份：%s\n", b)
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(os.Stderr, "[secops][警告] %s\n", w)
	}
	if res.CheckOutput != "" {
		fmt.Fprintf(os.Stderr, "[secops][nginx] nginx -t 输出：\n%s\n", res.CheckOutput)
	}
}

func actionText(action string) string {
	switch action {
	case "created":
		return "新建"
	case "updated":
		return "更新"
	case "removed":
		return "移除（已不再需要）"
	default:
		return "无需改动"
	}
}

// reportTrap 报蜜罐 location 落到哪里：默认开启的 nginx-secops-trap 靠它拿数据。
func reportTrap(res nginxlog.Result) {
	if res.TrapServers == 0 {
		return
	}
	if len(res.TrapFiles) > 0 {
		fmt.Printf("[secops][nginx] 蜜罐 location：%d 个 server（%s）\n", res.TrapServers, joinBrief(res.TrapFiles))
	} else {
		fmt.Printf("[secops][nginx] 蜜罐 location：%d 个 server 已有等价配置，跳过\n", res.TrapServers)
	}
}

// reportArtifacts 报日志文件与 logrotate：只报"这次真做了事"的，避免安装日志噪音。
func reportArtifacts(res nginxlog.Result) {
	if res.TrapLogCreated {
		fmt.Printf("[secops][nginx] 已预建蜜罐日志：%s（否则 fail2ban 的 logpath 不存在会启动失败）\n", res.TrapLogPath)
	}
	if res.LogrotateFile != "" && res.LogrotateState != "none" {
		fmt.Printf("[secops][logrotate] %s：%s（轮转后 kill -USR1 让 nginx 重开文件）\n",
			res.LogrotateFile, actionText(res.LogrotateState))
	}
}

// joinBrief 只列前两个文件名，避免安装日志被长路径刷屏。
func joinBrief(files []string) string {
	if len(files) <= 2 {
		return strings.Join(files, "、")
	}
	return strings.Join(files[:2], "、") + " 等"
}
