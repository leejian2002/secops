// run.go 负责"算窗口 → 采数据 → 渲染 → 归档 → 投递 → 记账"的全流程，
// 以及 daemon 里的定时调度。
//
// 幂等设计：每一种报告用"窗口 Key"做去重。同一期发过就不再发；
// 发送失败的期次最多重试 3 次（每次间隔 10 分钟），之后停止并在审计里留痕，
// 避免 SMTP 挂了以后每 30 秒重试一次把对方服务器打成黑名单。

package report

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
)

// RunOptions 控制一次生成。
type RunOptions struct {
	// DryRun 只渲染，不归档、不投递、不写状态（Web 预览与会话调试用）
	DryRun bool
	// Force 忽略"这一期已经发过"的判断（重发某个窗口时用）
	Force bool
	// Trigger 记录触发来源：schedule|manual|cli|web
	Trigger string
	// TriggerAt 指定触发时刻（补发历史窗口时用）；零值取 Now
	TriggerAt time.Time
	Now       time.Time
}

// RunResult 是一次生成的结果。
type RunResult struct {
	Kind     Kind   `json:"kind"`
	Window   Window `json:"window"`
	Subject  string `json:"subject"`
	Markdown string `json:"markdown,omitempty"`
	// Recipients 是这份报告"实际会发给谁"（可能来自告警渠道继承）。
	Recipients          []string   `json:"recipients"`
	RecipientsInherited bool       `json:"recipients_inherited"`
	Send                SendResult `json:"send"`
	Skipped             bool       `json:"skipped"`
	SkipReason          string     `json:"skip_reason,omitempty"`
	State               LastRun    `json:"state"`
	Snapshot            *Snapshot  `json:"snapshot,omitempty"`
	Took                string     `json:"took"`
	Catchup             bool       `json:"catchup"`
}

// Run 生成并（非 dry-run 时）投递一份报告。ignoreIPs 是用户点过"忽略"的
// 扫描源 IP，命中者不计入报告中的安全统计。
func Run(cfg *config.Config, paths config.Paths, lg *audit.Log, k Kind, o RunOptions, ignoreIPs map[string]bool) (RunResult, error) {
	start := time.Now()
	res := RunResult{Kind: k}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.Trigger == "" {
		o.Trigger = "cli"
	}
	loc := Loc(cfg)

	plan, err := Ensure(cfg, PlanPath(paths.StateDir))
	if err != nil {
		return res, err
	}
	sched := plan.Get(k)
	// 全局开关 cfg.Report.Enabled 不再作为运行门控：定时调度由 Watch 按逐类
	// Schedule.Enabled 决定是否触发，手动触发（web/cli）是用户明确意图。
	// 之前这里用全局开关直接跳过，导致"Web 上设置了日报但 config.json 里
	// report.enabled=false"时整条链路不发，邮件/webhook 都收不到。

	trig := o.TriggerAt
	if trig.IsZero() {
		// 手工生成时对齐"计划最近一次的触发点"，这样 report gen weekly 补的是
		// 上周（而不是"从今天往前推 7 天"这种没人对得上的窗口）。
		if t, err := NextTrigger(k, sched, o.Now, loc); err == nil {
			trig = t
		} else {
			trig = o.Now
		}
	}
	win := WindowOf(k, trig, loc)
	res.Window = win
	res.Catchup = false

	st, _ := LoadState(StatePath(paths.StateDir))
	last, hasLast := st.Last[string(k)]
	if !o.DryRun && !o.Force && hasLast && last.WindowKey == win.Key {
		switch last.Result {
		case "ok", "partial":
			res.Skipped = true
			res.SkipReason = fmt.Sprintf("这一期（%s）已经发过：%s", win.Key, last.SentAt.In(loc).Format("2006-01-02 15:04:05"))
			res.State = last
			return res, nil
		case "error":
			if last.Tries >= 3 {
				res.Skipped = true
				res.SkipReason = fmt.Sprintf("这一期（%s）已连续失败 %d 次，停止重试；请修好通道后手工重发", win.Key, last.Tries)
				res.State = last
				return res, nil
			}
			if time.Since(last.SentAt) < 10*time.Minute {
				res.Skipped = true
				res.SkipReason = "上次投递失败不足 10 分钟，等待退避"
				res.State = last
				return res, nil
			}
		}
	}

	snap := Collect(cfg, paths, k, win, trig, sched.IncludeNames, ignoreIPs)
	res.Snapshot = &snap
	res.Subject = Subject(snap, sched)
	eff := EffectiveRecipients(cfg, sched)
	// 只有真的勾了 mail 才谈得上"发给谁"；没勾时执行结果里不能声称发给别人。
	if eff.MailEnabled {
		res.Recipients = eff.Recipients
		res.RecipientsInherited = eff.Inherited
	}

	catchup := !o.DryRun && o.Now.Sub(trig) > 2*time.Hour
	res.Markdown = Markdown(snap, sched, RenderOpts{Trigger: o.Trigger, Loc: loc, Catchup: catchup})

	if o.DryRun {
		res.Send = SendResult{Channels: map[string]string{}, Result: "dry-run"}
		res.Took = time.Since(start).Round(time.Millisecond).String()
		return res, nil
	}

	// 1) 归档（无论外发成功与否都留原始件）
	dir := ArchiveDir(paths.Root)
	file, aerr := Archive(dir, Delivery{Kind: k, Window: win, Subject: res.Subject, Markdown: res.Markdown}, o.Now)
	if aerr != nil {
		return res, fmt.Errorf("归档失败（报告不外发，避免丢了原件的报告被当成已送达）: %w", aerr)
	}
	res.Send.Files = []string{file}

	// 2) 投递
	res.Send = mergeSend(res.Send, Deliver(cfg, sched, Delivery{
		Kind: k, Window: win, Subject: res.Subject, Markdown: res.Markdown,
	}))

	// 3) 记账
	lr := LastRun{
		WindowKey: win.Key, TriggerAt: trig, SentAt: o.Now,
		Result: res.Send.Result, Error: res.Send.Error,
		Files: res.Send.Files, Channels: res.Send.Channels,
		Recipients: res.Send.Recipients, TriggerKind: o.Trigger,
	}
	if hasLast && last.WindowKey == win.Key {
		lr.Tries = last.Tries + 1
	}
	st.Last[string(k)] = lr
	if err := SaveState(StatePath(paths.StateDir), st); err != nil {
		fmt.Fprintf(os.Stderr, "警告: 保存报告发送状态失败（下一轮可能重复发送该期）: %v\n", err)
	}
	res.State = lr

	// 4) 审计
	if lg != nil {
		detail := map[string]any{
			"window":      win.Key,
			"window_from": win.Start.Format(time.RFC3339),
			"window_to":   win.End.Format(time.RFC3339),
			"trigger":     o.Trigger,
			"channels":    res.Send.Channels,
			"files":       res.Send.Files,
			"recipients":  res.Send.Recipients,
			"inherited":   res.RecipientsInherited,
		}
		if res.Send.Error != "" {
			detail["error"] = res.Send.Error
		}
		resultCode := "ok"
		if res.Send.Result == "error" {
			resultCode = "error"
		} else if res.Send.Result == "partial" {
			resultCode = "partial"
		}
		lg.Append(audit.Entry{
			Actor: "scheduler", Action: "report.send", Target: string(k),
			Result: resultCode, Detail: detail,
		})
	}

	// 5) 归档清理（失败不致命）：每类报告各保留最近 ReportKeep 份。
	if n, err := PruneArchives(dir, ReportKeep, o.Now); err == nil && n > 0 {
		fmt.Fprintf(os.Stderr, "已清理 %d 份过期报告归档\n", n)
	}
	res.Took = time.Since(start).Round(time.Millisecond).String()
	return res, nil
}

func mergeSend(a, b SendResult) SendResult {
	out := b
	if len(a.Files) > 0 {
		out.Files = a.Files
	}
	return out
}

// Status 是给 CLI/Web 的只读视图：计划 + 告警 + 最近发送 + 归档列表。
type Status struct {
	Enabled  bool   `json:"enabled"`
	Timezone string `json:"timezone"`
	KeepDays int    `json:"keep_days"`
	Plan     Plan   `json:"plan"`
	// Effective 给出每类报告"实际发送给谁"，界面直接用，不自己再拼一遍继承逻辑。
	Effective map[string]Effective `json:"effective"`
	Warnings  map[string][]string  `json:"warnings"`
	// Hints 是"能发但可能不是你想的那样"的提示（未启用、告警渠道可用却没勾对应通道）。
	Hints     map[string][]string `json:"hints"`
	Last      map[string]LastRun  `json:"last"`
	Archives  []ArchiveInfo       `json:"archives"`
	UpdatedAt time.Time           `json:"updated_at"`
}

// ArchiveInfo 是一份已归档报告的元信息。
type ArchiveInfo struct {
	Name string    `json:"name"`
	Path string    `json:"path"`
	Size int64     `json:"size"`
	Mod  time.Time `json:"mod"`
}

// BuildStatus 汇总当前报告状态。
func BuildStatus(cfg *config.Config, paths config.Paths) Status {
	plan, _ := Ensure(cfg, PlanPath(paths.StateDir))
	st := Status{
		Enabled: cfg.Report.Enabled, Timezone: cfg.Report.Timezone, KeepDays: cfg.Report.KeepDays,
		Plan: plan, Effective: map[string]Effective{}, Warnings: map[string][]string{},
		Hints: map[string][]string{}, Last: map[string]LastRun{}, UpdatedAt: plan.UpdatedAt,
	}
	for _, k := range Kinds() {
		st.Effective[string(k)] = EffectiveRecipients(cfg, plan.Get(k))
		if w := Warnings(cfg, k, plan.Get(k)); len(w) > 0 {
			st.Warnings[string(k)] = w
		}
		if h := Hints(cfg, k, plan.Get(k)); len(h) > 0 {
			st.Hints[string(k)] = h
		}
	}
	if s, err := LoadState(StatePath(paths.StateDir)); err == nil {
		st.Last = s.Last
	}
	st.Archives = listArchives(ArchiveDir(paths.Root), 20)
	return st
}

func listArchives(dir string, limit int) []ArchiveInfo {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []ArchiveInfo{}
	}
	var out []ArchiveInfo
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, ArchiveInfo{Name: e.Name(), Path: filepath.Join(dir, e.Name()), Size: fi.Size(), Mod: fi.ModTime()})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Mod.After(out[j].Mod) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// Watch 是 daemon 的调度循环：每 30 秒问一次"有没有到点没发的"。
//
// 刻意不做 cron 解析：三种格式（HH:MM / DOW HH:MM / DD HH:MM）已经覆盖运维诉求，
// 语法越简单越不容易在凌晨三点出错。
func Watch(cfg *config.Config, paths config.Paths, lg *audit.Log, every time.Duration, stop <-chan struct{}, ignoreLoader func() map[string]bool) {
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
		// 计划可能在 Web 上被改过：每轮重新读，避免"改了不生效"
		plan, err := Ensure(cfg, PlanPath(paths.StateDir))
		if err != nil {
			fmt.Fprintf(os.Stderr, "报告计划读取失败: %v\n", err)
			continue
		}
		now := time.Now()
		loc := Loc(cfg)
		for _, k := range Kinds() {
			s := plan.Get(k)
			if !s.Enabled {
				continue
			}
			trig, err := NextTrigger(k, s, now, loc)
			if err != nil {
				fmt.Fprintf(os.Stderr, "报告 %s 的计划无效（%q）：%v\n", k, s.At, err)
				continue
			}
			if now.Before(trig) {
				continue
			}
			var ignoreIPs map[string]bool
			if ignoreLoader != nil {
				ignoreIPs = ignoreLoader()
			}
			if _, err := Run(cfg, paths, lg, k, RunOptions{
				Trigger: "schedule", TriggerAt: trig, Now: now,
			}, ignoreIPs); err != nil {
				fmt.Fprintf(os.Stderr, "报告 %s 生成失败: %v\n", k, err)
			}
		}
	}
}
