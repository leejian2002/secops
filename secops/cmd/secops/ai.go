package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"secops/internal/llm"
	"secops/internal/rulefactory"
)

// ---------- ai 规则工厂 ----------

func cmdAI(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: secops ai draft|list|show|approve|promote")
		return 2
	}
	switch args[0] {
	case "draft":
		return aiDraft(args[1:])
	case "list":
		return aiList(args[1:])
	case "show":
		return aiShow(args[1:])
	case "approve":
		return aiApprove(args[1:])
	case "promote":
		return aiPromote(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "未知 ai 子命令 %q\n", args[0])
		return 2
	}
}

func aiDraft(args []string) int {
	fs, cp, root := newFS("ai draft")
	source := fs.String("log-source", "", "日志来源（如 nginx/sshd）")
	logPath := fs.String("log", "", "采样日志文件（只用于本地脱敏与干跑）")
	dryLog := fs.String("dry-run-log", "", "干跑用的真实日志；默认与 --log 相同")
	hint := fs.String("hint", "", "给模型的额外提示")
	lines := fs.Int("lines", rulefactory.DefaultSampleLines, "采样行数上限（最大 300）")
	asJSON := fs.Bool("json", false, "输出完整 JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *source == "" || *logPath == "" {
		fmt.Fprintln(os.Stderr, "必须指定 --log-source 与 --log")
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	if !b.cfg.AI.Enabled {
		return die(fmt.Errorf("AI 规则工厂未启用：请在 config.json 设置 ai.enabled=true（默认关闭，避免把日志发往外部）"))
	}
	key, err := b.cfg.AIKey()
	if err != nil {
		return die(err)
	}
	client, err := llm.NewClient(llm.Options{
		Protocol: b.cfg.AI.Protocol, BaseURL: b.cfg.AI.BaseURL, Endpoint: b.cfg.AI.Endpoint,
		Model: b.cfg.AI.Model, Key: key,
		Timeout: time.Duration(b.cfg.AI.TimeoutSeconds) * time.Second, MaxTokens: b.cfg.AI.MaxTokens,
	})
	if err != nil {
		return die(err)
	}
	raw, err := readLimitedFile(*logPath, 4<<20)
	if err != nil {
		return die(err)
	}
	gateLog := *dryLog
	if gateLog == "" {
		gateLog = *logPath
	}
	rec, genErr := rulefactory.Generate(context.Background(), rulefactory.Options{
		Client:   client,
		Audit:    b.lg,
		StateDir: b.p.StateDir,
		Actor:    "cli",
		MaxLines: *lines,
	}, rulefactory.Input{
		LogSource:     *source,
		LogPath:       *logPath,
		Hint:          *hint,
		Log:           raw,
		DryRunLogPath: gateLog,
	})
	if rec.ID != "" {
		if *asJSON {
			printJSON(rec)
		} else {
			printDraft(rec)
		}
	}
	if genErr != nil {
		var rej *rulefactory.RejectedError
		if errors.As(genErr, &rej) {
			fmt.Fprintf(os.Stderr, "已拒绝: %v\n", rej)
			return 3
		}
		return die(genErr)
	}
	fmt.Fprintf(os.Stderr, "\n草案未生效。人工审阅后执行：secops ai approve %s --yes（先进入 log-only 影子期）\n", rec.ID)
	return 0
}

func aiList(args []string) int {
	fs, cp, root := newFS("ai list")
	asJSON := fs.Bool("json", false, "输出 JSON")
	limit := fs.Int("limit", 20, "最多显示条数")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	recs, corrupt, err := rulefactory.ListRecords(b.p.StateDir)
	if err != nil {
		return die(err)
	}
	if *asJSON {
		if len(recs) > *limit {
			recs = recs[:*limit]
		}
		printJSON(map[string]any{"items": recs, "corrupt": corrupt})
		return 0
	}
	if len(recs) == 0 {
		fmt.Println("暂无 AI 规则草案")
		return 0
	}
	fmt.Printf("%-24s %-9s %-30s %-8s %s\n", "ID", "状态", "规则名", "命中", "创建时间")
	n := 0
	for _, r := range recs {
		if n >= *limit {
			break
		}
		name := r.Draft.Name
		if name == "" {
			name = "-"
		}
		fmt.Printf("%-24s %-9s %-30s %-8d %s\n", r.ID, r.Status, name, r.Gate.Matched,
			r.CreatedAt.Format("2006-01-02 15:04:05"))
		n++
	}
	if corrupt > 0 {
		fmt.Printf("（%d 个损坏的草案文件被跳过）\n", corrupt)
	}
	return 0
}

func aiShow(args []string) int {
	fs, cp, root := newFS("ai show")
	asJSON := fs.Bool("json", false, "输出 JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	id, err := oneID(fs.Args())
	if err != nil {
		return die(err)
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	rec, err := rulefactory.LoadRecord(b.p.StateDir, id)
	if err != nil {
		return die(err)
	}
	if *asJSON {
		printJSON(rec)
		return 0
	}
	printDraft(rec)
	return 0
}

func aiApprove(args []string) int {
	return aiConfirm(args, "approve")
}

func aiPromote(args []string) int {
	return aiConfirm(args, "promote")
}

func aiConfirm(args []string, action string) int {
	fs, cp, root := newFS("ai " + action)
	yes := fs.Bool("yes", false, "确认执行（必须显式给出）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	id, err := oneID(fs.Args())
	if err != nil {
		return die(err)
	}
	if !*yes {
		return die(fmt.Errorf("必须显式加 --yes；此操作会改动 fail2ban 配置（不会调用 fw apply）"))
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	opts := rulefactory.Options{Audit: b.lg, StateDir: b.p.StateDir, Actor: "cli"}
	var rec rulefactory.Record
	if action == "approve" {
		rec, err = rulefactory.Approve(b.cfg, opts, id, "cli")
	} else {
		rec, err = rulefactory.Promote(b.cfg, opts, id, "cli")
	}
	if rec.ID != "" {
		printDraft(rec)
	}
	if err != nil {
		return die(err)
	}
	if action == "approve" {
		fmt.Fprintln(os.Stderr, "已进入 log-only 影子期（banaction=dummy）。观察命中后再执行：secops ai promote "+rec.ID+" --yes")
	} else {
		fmt.Fprintln(os.Stderr, "已切换到正式封禁（banaction=nftables-multiport）。如需回滚，删除对应 jail/filter 并 reload fail2ban。")
	}
	return 0
}

func oneID(rest []string) (string, error) {
	switch len(rest) {
	case 0:
		return "", fmt.Errorf("缺少草案 ID")
	case 1:
		return rest[0], nil
	default:
		return "", fmt.Errorf("多余参数: %v", rest[1:])
	}
}

func readLimitedFile(path string, max int64) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("读取日志 %s 失败: %w", path, err)
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s 是目录", path)
	}
	if st.Size() > max {
		return nil, fmt.Errorf("日志 %s 超过 %d MiB，请先截取样本", path, max>>20)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取日志 %s 失败: %w", path, err)
	}
	return b, nil
}

func printDraft(r rulefactory.Record) {
	fmt.Printf("草案 ID : %s\n状态    : %s\n规则名  : %s\n来源    : %s\n模型    : %s @ %s\n",
		r.ID, r.Status, r.Draft.Name, r.Draft.LogSource, r.Model, r.Provider)
	if r.Draft.Kind != "" {
		fmt.Printf("类型    : %s\n", r.Draft.Kind)
	}
	if r.SampleLines > 0 {
		fmt.Printf("采样    : %d 行（sha256 %s）\n", r.SampleLines, shortHash(r.SampleSHA256))
	}
	fmt.Printf("干跑    : matched=%d missed=%d passed=%v\n", r.Gate.Matched, r.Gate.Missed, r.Gate.Passed)
	if r.Gate.Error != "" {
		fmt.Printf("干跑错误: %s\n", r.Gate.Error)
	}
	if r.Error != "" {
		fmt.Printf("错误    : %s\n", r.Error)
	}
	for _, w := range r.Warnings {
		fmt.Printf("提示    : %s\n", w)
	}
	if r.Draft.FailRegex != "" {
		fmt.Printf("\n--- filter（草案）---\n%s", r.FilterText)
		fmt.Printf("\n--- jail（影子期预览）---\n%s", r.JailShadow)
		if r.NFTPreview != "" {
			fmt.Printf("\n%s", r.NFTPreview)
		}
	}
	if r.InstalledFilter != "" {
		fmt.Printf("\n已安装  : %s\n已安装  : %s\n", r.InstalledFilter, r.InstalledJail)
	}
}

func shortHash(s string) string {
	if len(s) <= 16 {
		return s
	}
	return s[:16] + "…"
}
