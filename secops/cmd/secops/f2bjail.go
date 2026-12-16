// f2b jail：把一个内置模板直接落成 jail（安装脚本用它打开"默认开启"的蜜罐规则）。
//
// 与 Web 上的启用不同，这里没有"回放真实日志"的样本（全新机器的日志天生是空的），
// 所以校验换成两条硬前提：
//   - logpath 必须存在（fail2ban 在 logpath 不存在时启动会失败）；
//   - fail2ban-client -t 必须通过（配置语法/字段），失败自动回滚文件。
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"secops/internal/f2b"
)

func f2bJailCmd(args []string) int {
	fs := flag.NewFlagSet("f2b jail", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jailDir := fs.String("jail-dir", "/etc/fail2ban/jail.d", "jail 目录")
	filterDir := fs.String("filter-dir", "/etc/fail2ban/filter.d", "filter 目录")
	enable := fs.Bool("enable", false, "启用该 jail（写 enabled=true）")
	disable := fs.Bool("disable", false, "停用该 jail（写 enabled=false，保留文件便于再启用）")
	force := fs.Bool("force", false, "日志不存在时也写（fail2ban 会因 logpath 缺失启动失败，慎用）")
	noReload := fs.Bool("no-reload", false, "只写文件并校验，不 reload")
	asJSON := fs.Bool("json", false, "以 JSON 输出")
	name := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
	}
	if name == "" || (*enable == *disable) {
		fmt.Fprintln(os.Stderr, "用法: secops f2b jail <模板名> --enable|--disable [--no-reload] [--force]")
		return 2
	}
	p, ok := f2b.Templates()[name]
	if !ok {
		fmt.Fprintf(os.Stderr, "未知模板 %q（用 secops f2b list 看可用模板）\n", name)
		return 2
	}
	p.Enabled = *enable

	if !f2b.Available() {
		fmt.Printf("[secops][f2b] 跳过 %s：本机没有 fail2ban-client（未安装 fail2ban），装好后重跑 sudo secops f2b jail %s --%s\n",
			p.Name, p.Name, enabledFlag(p.Enabled))
		return 0
	}
	if p.Enabled && !f2b.LogReadable(p.LogPath) && !*force {
		// 日志不存在时写 enabled=true 会让 fail2ban 起不来，比"没启用"严重得多。
		fmt.Printf("[secops][f2b] 跳过 %s：日志 %s 不存在（fail2ban 的 logpath 缺失会启动失败）。"+
			"先跑 sudo secops nginx-log 把日志接通，或加 --force 强行启用\n", p.Name, p.LogPath)
		return 0
	}
	if !p.Enabled {
		if _, err := os.Stat(filepath.Join(*jailDir, p.Name+".local")); os.IsNotExist(err) {
			fmt.Printf("[secops][f2b] %s 本来就没启用，无需停用\n", p.Name)
			return 0
		}
	}
	// 幂等：jail 与 filter 内容已经一致时不动 fail2ban（重复安装不该白白重启 jail）。
	if sameJailState(*jailDir, *filterDir, p) {
		fmt.Printf("[secops][f2b] %s 已是目标状态，无需改动（重复部署不会重复重启 jail）\n", p.Name)
		return 0
	}

	res, err := f2b.Apply(p, f2b.ApplyOptions{
		FilterDir: *filterDir, JailDir: *jailDir, Reload: !*noReload,
		Now: time.Now().UTC().Format(time.RFC3339),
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
	if err != nil {
		fmt.Fprintf(os.Stderr, "[secops][f2b] %s 失败：%v\n", p.Name, err)
		return 1
	}
	state := "已停用"
	if p.Enabled {
		state = fmt.Sprintf("已启用（maxretry=%d，bantime=%d 秒，日志 %s）", p.MaxRetry, p.BanTime, p.LogPath)
	}
	fmt.Printf("[secops][f2b] %s %s：%s\n", p.Name, state, res.JailPath)
	if res.Tested {
		fmt.Printf("[secops][f2b] fail2ban-client -t 通过")
		if res.Reloaded {
			fmt.Println("，已 reload")
		} else {
			fmt.Println("；未 reload（fail2ban 没在跑或按要求跳过），启动后生效")
		}
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(os.Stderr, "[secops][警告] %s\n", w)
	}
	return 0
}

func enabledFlag(enabled bool) string {
	if enabled {
		return "enable"
	}
	return "disable"
}

// sameJailState 判断"jail 文件 + 自建 filter 已经与目标状态一致"。
//
// 渲染结果里的「生成时间」每次都会变，比较时忽略它；自建 filter 原样比对，
// 发行版自带的 filter 不看（我们也不写）。
func sameJailState(jailDir, filterDir string, p f2b.Params) bool {
	old, err := os.ReadFile(filepath.Join(jailDir, p.Name+".local"))
	if err != nil {
		return false
	}
	desired, err := f2b.Render(p, "")
	if err != nil {
		return false
	}
	if dropGeneratedAt(string(old)) != dropGeneratedAt(desired) {
		return false
	}
	if text, ok := f2b.Filters()[p.Filter]; ok {
		cur, err := os.ReadFile(filepath.Join(filterDir, p.Filter+".conf"))
		if err != nil || string(cur) != text {
			return false
		}
	}
	return true
}

// dropGeneratedAt 去掉渲染结果里的「生成时间」行，避免每次都判定为"内容变了"。
func dropGeneratedAt(s string) string {
	var keep []string
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "# 生成时间：") {
			continue
		}
		keep = append(keep, line)
	}
	return strings.Join(keep, "\n")
}
