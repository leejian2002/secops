package f2b

// diagnose.go 把"回放失败 / 命中 0"翻译成"原因 + 照做步骤 + 可复制配置"。
//
// 背景（真机反馈）：
//   - nginx 模板启用时报 `open /var/log/nginx/access.secops.log: no such file or directory`，
//     用户看到的只是原始报错，不知道要先把 deploy/nginx/secops-anti-scan.conf 合进 nginx；
//   - sshd-ddos 报 `ERROR: No failure-id group in /etc/fail2ban/filter.d/sshd-ddos.conf`，
//     真实原因是本机 fail2ban 1.0.2 根本没有这个 filter 文件（上游 0.10 起已并入
//     sshd.conf 的 ddos 模式），fail2ban-regex 把不存在的 filter 名当成了正则字面量。
//
// 这两类都不能原样抛给用户：必须说清"是什么、为什么、下一步做什么"，并给出能直接
// 复制粘贴的配置。诊断只读取文件与 PATH，不改任何系统状态。

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// nginxConfDir 用于判断本机是否装了 nginx；单测可替换。
var nginxConfDir = "/etc/nginx"

// NginxSecopsSnippet 是 nginx 侧必须补的两段配置（与 deploy/nginx/secops-anti-scan.conf 同源）。
//
// 刻意分成 A/B 两段：log_format 只在 http 上下文合法，access_log/location 只在
// server 上下文合法，整段 include 进 server 会让 nginx 启动失败。
const NginxSecopsSnippet = `# ---- A 段：加进 /etc/nginx/nginx.conf 的 http { } 内 ----
log_format secops '$remote_addr - $remote_user [$time_local] "$request" '
                  '$status $body_bytes_sent "$http_referer" "$http_user_agent" '
                  'rt=$request_time urt=$upstream_response_time';

# ---- B 段：加进站点的 server { } 内 ----
access_log /var/log/nginx/access.secops.log secops;
location ~ ^/(secops-trap|\.secops-canary) {
    access_log /var/log/nginx/secops-trap.log secops;
    return 404;
}`

// DryRunProblem 是一份可读的回放失败说明。
type DryRunProblem struct {
	// Code 供程序判断：logpath_invalid / log_missing / filter_missing /
	// filter_invalid / no_match / regex_error。
	Code string `json:"code"`
	// Reason 是一句中文原因（不是原始报错）。
	Reason string `json:"reason"`
	// Steps 是照做步骤，按顺序执行。
	Steps []string `json:"steps,omitempty"`
	// Snippet 是可直接复制的配置（nginx 场景）。
	Snippet string `json:"snippet,omitempty"`
	// SnippetHint 说明片段该放到哪里。
	SnippetHint string `json:"snippet_hint,omitempty"`
	// Detail 保留原始报错，只用于排障。
	Detail string `json:"detail,omitempty"`
}

// Text 把诊断拼成一段可直接展示/复制的多行文字。
func (d *DryRunProblem) Text() string {
	if d == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(d.Reason)
	if len(d.Steps) > 0 {
		b.WriteString("\n照做步骤：")
		for i, s := range d.Steps {
			fmt.Fprintf(&b, "\n  %d) %s", i+1, s)
		}
	}
	if d.Snippet != "" {
		b.WriteString("\n可复制的配置")
		if d.SnippetHint != "" {
			b.WriteString("（" + d.SnippetHint + "）")
		}
		b.WriteString("：\n")
		b.WriteString(d.Snippet)
	}
	if d.Detail != "" {
		b.WriteString("\n原始报错（排障用）：" + d.Detail)
	}
	return b.String()
}

// DiagnoseDryRun 按"日志 → filter → 回放结果"的顺序定位问题。
//
// filterPath 为空表示 filter 一定存在（自建规则写在临时文件里），跳过文件检查。
func DiagnoseDryRun(p Params, filterPath string, res DryRunResult, runErr error) *DryRunProblem {
	if err := ValidateLogPath(p.LogPath); err != nil {
		return &DryRunProblem{
			Code:   "logpath_invalid",
			Reason: "日志路径不合法：" + err.Error(),
			Steps: []string{
				"打开该模板行的「改日志」，填入规范化的绝对路径（如 /var/log/nginx/access.log）",
				"保存后再点「预览」，确认回放能读到日志",
			},
		}
	}
	if st, err := os.Stat(p.LogPath); err != nil || st.IsDir() {
		return diagnoseMissingLog(p, err)
	}

	raw := strings.TrimSpace(res.Raw)
	if runErr != nil {
		raw = strings.TrimSpace(raw + "\n" + runErr.Error())
	}
	if filterPath != "" {
		if _, err := os.Stat(filterPath); err != nil {
			return diagnoseMissingFilter(p, filterPath)
		}
	}
	if runErr != nil {
		if strings.Contains(raw, "No failure-id group") {
			// filter 文件存在但规则里没有 <HOST> 捕获组：上游版本写坏了或规则不完整。
			return &DryRunProblem{
				Code: "filter_invalid",
				Reason: fmt.Sprintf("filter %s 里没有 <HOST> 捕获组，fail2ban 无法确定要封谁；"+
					"这属于该 filter 本身不合规，不是模板阈值写错", filterPath),
				Steps: []string{
					"改用本机可用的 filter（如在模板里把 filter 换成 sshd），或删除该模板",
					"用「新增模板」自己填日志路径与 failregex（必须且只能包含一个 <HOST>），保存后先预览回放",
				},
				Detail: raw,
			}
		}
		return &DryRunProblem{
			Code:   "regex_error",
			Reason: "fail2ban-regex 回放失败：日志或 filter 语法有问题，规则还没能开始匹配",
			Steps: []string{
				fmt.Sprintf("在机器上手工复核：sudo fail2ban-regex %s %s", p.LogPath, filterPath),
				"若是自建规则，先修正 failregex（fail2ban 用的是 Python 正则），再重新预览",
				"确认 fail2ban 配置本身可用：sudo fail2ban-client -t",
			},
			Detail: raw,
		}
	}
	if res.Matched > 0 {
		return nil
	}
	reason := fmt.Sprintf("规则能读到 %s，但最近 2 MiB 里命中 0 条：日志格式与规则不匹配，或最近没有这种行为", p.LogPath)
	if st, err := os.Stat(p.LogPath); err == nil && st.Size() == 0 {
		reason = fmt.Sprintf("%s 是空文件：对应服务还没产生日志（或刚轮转），现在启用只会白跑", p.LogPath)
	}
	return &DryRunProblem{
		Code:   "no_match",
		Reason: reason,
		Steps: []string{
			"确认该日志用的是模板假设的格式（nginx 需 log_format secops 或 combined，且字段顺序一致）",
			fmt.Sprintf("手工复核命中：sudo fail2ban-regex %s %s", p.LogPath, filterPath),
			"确认最近确实有对应行为（换一个日志路径或等出现失败记录后再启用）",
			"要先观察一段时间：勾选「影子期」启用（banaction=dummy，只记录不真封）",
		},
	}
}

// diagnoseMissingLog 处理"日志文件不存在"：nginx 场景给出必须补的配置片段。
func diagnoseMissingLog(p Params, statErr error) *DryRunProblem {
	prob := &DryRunProblem{Code: "log_missing"}
	if statErr == nil {
		prob.Reason = fmt.Sprintf("日志路径 %s 是目录，不是日志文件", p.LogPath)
		prob.Steps = []string{
			"点「改日志」，填到具体文件（如 /var/log/nginx/access.secops.log）",
		}
		return prob
	}
	if !os.IsNotExist(statErr) {
		prob.Reason = fmt.Sprintf("读不到日志 %s：%v（权限不足或被安全模块拦截）", p.LogPath, statErr)
		prob.Steps = []string{
			"确认该文件的属主/权限：fail2ban 以 root 读取，但目录若有 0700 或 ACL 限制仍会拒绝",
			"确认 AppArmor/SELinux 没有拦 fail2ban（dmesg | tail 查看 DENIED 记录）",
			"或点「改日志」把 logpath 指到实际可读的日志文件",
		}
		return prob
	}
	if isNginxLog(p) {
		return diagnoseMissingNginxLog(p)
	}
	prob.Reason = fmt.Sprintf("日志 %s 不存在：fail2ban 无从回放，启用后也不会命中", p.LogPath)
	prob.Steps = []string{
		"点该模板行的「改日志」，把 logpath 改成实际日志文件（必须是绝对路径）",
		"若日志属于某个服务（postfix / mysql / dovecot 等），先确认该服务已安装并启动，让日志生成",
		"本机根本不打算用这个服务：直接「删除」该模板，列表里不再显示",
	}
	return prob
}

func isNginxLog(p Params) bool {
	return strings.Contains(p.LogPath, "/nginx/") ||
		strings.HasPrefix(p.Filter, "nginx") || strings.HasPrefix(p.Name, "nginx")
}

// diagnoseMissingNginxLog 是问题 1 的正面回答：给出"要 include 的片段 + 放置位置 + 生效命令"。
func diagnoseMissingNginxLog(p Params) *DryRunProblem {
	prob := &DryRunProblem{
		Code:   "log_missing",
		Detail: "open " + p.LogPath + ": no such file or directory",
	}
	if st, err := os.Stat(nginxConfDir); err != nil || !st.IsDir() {
		prob.Reason = fmt.Sprintf("本机没有安装 nginx（%s 不存在），%s 模板当前不可用：该日志由 nginx 生成，"+
			"没有 nginx 就永远不会出现", nginxConfDir, p.Name)
		prob.Steps = []string{
			"不打算用 nginx：直接「删除」这个模板，列表里不再显示",
			"或点「改日志」把 logpath 指到其它已存在的访问日志（格式需与模板正则一致）",
			"确实要装 nginx：安装后把下面的片段合进配置，再回来预览",
		}
		prob.Snippet = NginxSecopsSnippet
		prob.SnippetHint = "A 段放 http 块、B 段放站点 server 块"
		return prob
	}
	prob.Reason = fmt.Sprintf("nginx 日志 %s 不存在：当前 nginx 没有按 secops 片段记录这份日志"+
		"（%s 只是可引用片段；安装脚本只自动补 log_format + access_log，不含限流/蜜罐）", p.LogPath, "deploy/nginx/secops-anti-scan.conf")
	prob.Steps = []string{
		"先重跑安装脚本里的自动接入：sudo secops nginx-log（没有 nginx 会跳过并说明原因）",
		"或手工把下面 A 段加进 /etc/nginx/nginx.conf 的 http { }（单独放 /etc/nginx/conf.d/*.conf 只放 A 段）",
		"把 B 段（access_log / 蜜罐 location）加进站点对应的 server { }",
		"sudo nginx -t && sudo systemctl reload nginx",
		fmt.Sprintf("访问一次站点后确认日志出现：ls -l %s，再点「预览」重试", p.LogPath),
		"不想用这个路径：点「改日志」把 logpath 指到实际日志（格式必须与 log_format secops/combined 一致）",
	}
	prob.Snippet = NginxSecopsSnippet
	prob.SnippetHint = "A 段放 http 块、B 段放站点 server 块，不能整段 include 进 server"
	return prob
}

// diagnoseMissingFilter 是问题 2 的正面回答。
//
// fail2ban-regex 的坑：filter 名找不到对应文件时，它把该参数当成"内联正则"，
// 于是报 `No failure-id group in 'sshd-ddos'`——看起来像我们的规则错了，实际是
// 本机没有这个上游 filter。
func diagnoseMissingFilter(p Params, filterPath string) *DryRunProblem {
	prob := &DryRunProblem{
		Code:   "filter_missing",
		Detail: "ERROR: No failure-id group in '" + filterPath + "'（filter 文件不存在时 fail2ban-regex 会把名字当正则字面量）",
	}
	prob.Reason = fmt.Sprintf("本机 fail2ban 没有 filter.d/%s.conf（fail2ban %s）：这是「上游 filter 在本机不适用」，"+
		"不是模板里的阈值或规则写错。fail2ban 0.10 起已把 sshd-ddos / postfix-sasl 这类独立 filter "+
		"并入 sshd.conf / postfix.conf，靠 mode 选择规则集。",
		p.Filter, ClientVersion())
	if sib := siblingFilters(filepath.Dir(filterPath)); len(sib) > 0 {
		prob.Steps = append(prob.Steps, "本机已有的可用 filter："+strings.Join(sib, "、")+
			"；内置的 sshd-ddos 已改成 filter=sshd + mode=ddos，postfix-sasl 改成 filter=postfix + mode=auth")
	}
	prob.Steps = append(prob.Steps,
		"不打算用这个服务（如本机没部署 WordPress/Postfix）：直接「删除」该模板",
		"想自己写规则：用「新增模板」填名称、日志路径和 failregex（必须且只能包含一个 <HOST>），保存后先「预览」回放",
	)
	return prob
}

// siblingFilters 列出同目录里与当前模板常用 filter 对应的、真实存在的文件。
func siblingFilters(dir string) []string {
	known := []string{"sshd", "nginx-http-auth", "nginx-botsearch", "nginx-limit-req", "postfix", "mysqld-auth"}
	var out []string
	for _, n := range known {
		if st, err := os.Stat(filepath.Join(dir, n+".conf")); err == nil && !st.IsDir() {
			out = append(out, n+".conf")
		}
	}
	return out
}

// LogReadable 判断日志是否可读（存在且不是目录）。
func LogReadable(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// LogEmpty 判断日志"存在但还没有任何记录"。
//
// 这和"回放命中 0 条"是两回事：空日志说明还没有流量，没有可回放的样本，
// 不能据此判定规则与日志格式不匹配（默认开启的蜜罐日志天生就是空的）。
func LogEmpty(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir() && st.Size() == 0
}

// HasNginx 用于管理台提示"本机没有 nginx，nginx 模板不可用"。
func HasNginx() bool {
	if st, err := os.Stat(nginxConfDir); err == nil && st.IsDir() {
		return true
	}
	_, err := exec.LookPath("nginx")
	return err == nil
}
