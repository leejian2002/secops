package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"secops/internal/config"
)

func mustLoc(t *testing.T, name string) *time.Location {
	t.Helper()
	l, err := time.LoadLocation(name)
	if err != nil {
		t.Fatalf("加载时区失败: %v", err)
	}
	return l
}

func TestWindowOfDaily(t *testing.T) {
	loc := mustLoc(t, "Asia/Shanghai")
	trig := time.Date(2026, 11, 21, 8, 30, 0, 0, loc)
	w := WindowOf(Daily, trig, loc)
	if w.End.Format("2006-01-02") != "2026-11-21" {
		t.Fatalf("日报窗口的结束日应为触发当日: %v", w.End)
	}
	if w.Start.Format("2006-01-02") != "2026-11-20" {
		t.Fatalf("日报窗口的起始日应为前一日: %v", w.Start)
	}
	if w.Key != "2026-11-20" {
		t.Fatalf("日报 Key 应覆盖前一日: %q", w.Key)
	}
}

func TestWindowOfWeeklyAndMonthly(t *testing.T) {
	loc := mustLoc(t, "Asia/Shanghai")
	// 2026-11-23 是周一
	trig := time.Date(2026, 11, 23, 8, 30, 0, 0, loc)
	wk := WindowOf(Weekly, trig, loc)
	if wk.End.Weekday() != time.Monday {
		t.Fatalf("周报窗口应在周一 00:00 结束: %v", wk.End)
	}
	if wk.End.Sub(wk.Start) != 7*24*time.Hour {
		t.Fatalf("周报窗口应为 7 天: %v", wk.End.Sub(wk.Start))
	}
	// Key 用窗口起始日，避免与自然周混淆
	if wk.Key != "2026-11-16" {
		t.Fatalf("周报 Key 应为窗口起始日 2026-11-16: %q", wk.Key)
	}
	if !strings.Contains(wk.Label, "2026-11-16") || !strings.Contains(wk.Label, "2026-11-22") {
		t.Fatalf("周报 Label 应写明实际窗口: %q", wk.Label)
	}

	m := WindowOf(Monthly, time.Date(2026, 12, 1, 8, 30, 0, 0, loc), loc)
	if m.Key != "2026-11" {
		t.Fatalf("12-01 触发的月报应覆盖 2026-11: %q", m.Key)
	}
	if m.Start.Format("2006-01-02") != "2026-11-01" || m.End.Format("2006-01-02") != "2026-12-01" {
		t.Fatalf("月报窗口应为 11-01..12-01: %v..%v", m.Start, m.End)
	}
}

func TestNextTrigger(t *testing.T) {
	loc := mustLoc(t, "Asia/Shanghai")
	now := time.Date(2026, 11, 21, 9, 0, 0, 0, loc) // 周六 09:00
	// daily 08:30 → 今天 08:30
	got, err := NextTrigger(Daily, Schedule{At: "08:30"}, now, loc)
	if err != nil {
		t.Fatal(err)
	}
	if got.Hour() != 8 || got.Minute() != 30 || got.Day() != 21 {
		t.Fatalf("daily 触发点错误: %v", got)
	}
	// daily 23:00（还没到）→ 昨天 23:00
	got, err = NextTrigger(Daily, Schedule{At: "23:00"}, now, loc)
	if err != nil {
		t.Fatal(err)
	}
	if got.Day() != 20 {
		t.Fatalf("未到点的 daily 应回退到昨天: %v", got)
	}
	// weekly MON 08:30 → 本周一 11-16 08:30
	got, err = NextTrigger(Weekly, Schedule{At: "MON 08:30"}, now, loc)
	if err != nil {
		t.Fatal(err)
	}
	if got.Weekday() != time.Monday || got.Day() != 16 {
		t.Fatalf("weekly MON 触发点错误: %v", got)
	}
	// monthly 1 08:30 → 本月 1 日
	got, err = NextTrigger(Monthly, Schedule{At: "1 08:30"}, now, loc)
	if err != nil {
		t.Fatal(err)
	}
	if got.Day() != 1 || got.Month() != time.November {
		t.Fatalf("monthly 触发点错误: %v", got)
	}
}

func TestParseRecipients(t *testing.T) {
	got, err := ParseRecipients("ops@example.com, sec@example.com;ops@example.com\nb@a.io")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("应去重为 3 个: %v", got)
	}
	for _, bad := range []string{"not-an-email", "a@b", "x@y\r\nBcc: evil@z.com", " a b@c.com "} {
		if _, err := ParseRecipients(bad); err == nil {
			t.Fatalf("应拒绝非法接收人: %q", bad)
		}
	}
	// 空串是合法的（表示清空接收人 = 继承告警渠道接收人）
	if _, err := ParseRecipients(""); err != nil {
		t.Fatalf("空接收人不应报错: %v", err)
	}
}

func TestValidateSchedule(t *testing.T) {
	cases := []struct {
		k   Kind
		s   Schedule
		err bool
		why string
	}{
		{Daily, Schedule{At: "08:30", Channels: []string{"file"}}, false, ""},
		{Daily, Schedule{At: "8:30"}, false, "允许单数字小时"},
		{Daily, Schedule{At: "25:00"}, true, "小时越界"},
		{Weekly, Schedule{At: "MON 08:30", Channels: []string{"file"}}, false, ""},
		{Weekly, Schedule{At: "星期天 08:30"}, true, "中文星期不支持"},
		{Monthly, Schedule{At: "31 08:30"}, true, "29-31 在 2 月排不出来"},
		{Monthly, Schedule{At: "1 08:30", Channels: []string{"file"}}, false, ""},
		// 启用 mail 但接收人留空是合法的：运行时会继承告警渠道接收人，
		// 真正"两边都没人"时由 Warnings 提示（见 inherit_test.go）。
		{Weekly, Schedule{At: "MON 08:30", Enabled: true, Channels: []string{"mail"}, Recipients: []string{}}, false, "mail 接收人留空 = 继承告警接收人"},
		{Daily, Schedule{At: "08:30", Enabled: true, Channels: []string{"file"}}, false, "只落盘不需要接收人"},
		{Daily, Schedule{At: "08:30", Channels: []string{"sms"}}, true, "未知通道"},
	}
	for i, c := range cases {
		err := Validate(c.k, c.s)
		if (err != nil) != c.err {
			t.Fatalf("case %d (%s): err=%v 期望错误=%v", i, c.why, err, c.err)
		}
	}
}

func TestPlanRoundTripAndDefaults(t *testing.T) {
	dir := t.TempDir()
	p := Defaults()
	p.Daily = Schedule{Enabled: true, At: "07:00", Recipients: []string{"ops@example.com"},
		Channels: []string{"mail", "file"}, Subject: "[ops]"}
	if err := Save(PlanPath(dir), p); err != nil {
		t.Fatal(err)
	}
	got, err := Load(PlanPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Daily.Enabled || got.Daily.At != "07:00" || len(got.Daily.Recipients) != 1 {
		t.Fatalf("回读不一致: %+v", got.Daily)
	}
	if !got.Weekly.Enabled == false || got.Weekly.At != "MON 08:30" {
		t.Fatalf("未改动的周报应保持默认: %+v", got.Weekly)
	}
	// 不存在的文件 → 默认计划，且默认不启用
	if _, err := Load(filepath.Join(dir, "nope.json")); err != nil {
		t.Fatal(err)
	}
}

func TestRenderMasksNamesAndSections(t *testing.T) {
	s := Snapshot{
		Kind:        Daily,
		Window:      Window{Key: "2026-11-20", Start: time.Date(2026, 11, 20, 0, 0, 0, 0, time.Local), End: time.Date(2026, 11, 21, 0, 0, 0, 0, time.Local)},
		GeneratedAt: time.Now(),
		Host:        HostStat{Hostname: "web-01", Kernel: "6.8", Uptime: "3d2h", Load: "0.1 0.2 0.3"},
		FW:          FWStat{NftBin: "/usr/sbin/nft", Backend: "nft", Table: "secops", TablePresent: true, Rules: 42},
		Policy:      PolicyStat{BasePresent: true, Allow: 12, ManualDeny: 3, DenyPorts: 4},
		Suggest:     SuggestStat{Open: 17, HighOpen: 17, ByKind: map[string]int{"public_port": 17}},
		Docker: DockerStat{Installed: true, Reachable: true, Containers: 12, PublicPorts: 8,
			Stale: []string{"失效网桥#1"}, Missing: []string{"未纳管网桥#1", "未纳管网桥#2"}},
		Audit:    AuditStat{InWindow: 9, ChainOK: true, ChainLen: 1024, Apply: 2, Confirm: 2},
		Findings: []Finding{{Level: "high", Title: "8 个对外发布端口", Detail: "确认是否在 deny_ports"}},
		Gaps:     []string{"不采集业务流量"},
	}
	md := Markdown(s, Schedule{}, RenderOpts{Trigger: "cli", Loc: time.Local})
	for _, want := range []string{"## 一句话结论", "## 关键指标", "## 需要处理", "## 口径与未覆盖", "web-01"} {
		if !strings.Contains(md, want) {
			t.Fatalf("报告缺少章节 %q\n%s", want, md)
		}
	}
	if strings.Contains(md, "br-") || strings.Contains(md, "docker0") {
		t.Fatalf("默认不应出现具体网桥名:\n%s", md)
	}
	// 主题不超过 78 字符
	sub := Subject(s, Schedule{})
	if len([]rune(sub)) > 78 {
		t.Fatalf("主题过长: %q", sub)
	}
}

func TestRunArchivesAndIsIdempotent(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default()
	cfg.Rebase(root)
	cfg.Report.KeepDays = 90
	p := cfg.Paths()
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	plan := Defaults()
	plan.Daily = Schedule{Enabled: true, At: "08:30", Channels: []string{"file"}}
	if err := Save(PlanPath(root), plan); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 21, 8, 30, 0, 0, time.Local)

	first, err := Run(cfg, p, nil, Daily, RunOptions{Trigger: "cli", Now: now, TriggerAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if first.Skipped {
		t.Fatalf("第一次不应跳过: %s", first.SkipReason)
	}
	if len(first.Send.Files) != 1 {
		t.Fatalf("应归档一份: %+v", first.Send)
	}
	if _, err := os.Stat(first.Send.Files[0]); err != nil {
		t.Fatalf("归档文件不存在: %v", err)
	}
	if first.Send.Result != "ok" {
		t.Fatalf("只有 file 通道时应为 ok: %+v", first.Send)
	}

	second, err := Run(cfg, p, nil, Daily, RunOptions{Trigger: "cli", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if !second.Skipped {
		t.Fatalf("同一期第二次应跳过，实际: %+v", second)
	}
	if !strings.Contains(second.SkipReason, "已经发过") {
		t.Fatalf("跳过原因应说明已发过: %q", second.SkipReason)
	}

	// dry-run 不写文件、不出归档
	dry, err := Run(cfg, p, nil, Daily, RunOptions{Trigger: "cli", DryRun: true, Now: now.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if dry.Markdown == "" || len(dry.Send.Files) != 0 {
		t.Fatalf("dry-run 不应归档: %+v", dry.Send)
	}
}

func TestWarningsForUnconfiguredChannels(t *testing.T) {
	cfg := config.Default()
	s := Schedule{Enabled: true, At: "08:30", Channels: []string{"mail", "webhook"}, Recipients: []string{"ops@example.com"}}
	w := Warnings(cfg, Daily, s)
	if len(w) < 2 {
		t.Fatalf("缺 SMTP 与 webhook 都应告警: %v", w)
	}
	cfg.Notify.SMTPHost = "smtp.example.com"
	cfg.Notify.SMTPPort = 25
	w = Warnings(cfg, Daily, s)
	joined := strings.Join(w, "|")
	if !strings.Contains(joined, "allow_plain_smtp") {
		t.Fatalf("25 端口应提示明文风险: %v", w)
	}
}
