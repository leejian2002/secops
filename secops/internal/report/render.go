// render.go 把快照渲染成"人能在一分钟看完"的 Markdown。
//
// 写作纪律：
//   - 先给结论（需要处理的几条），再给数据，最后给口径；
//   - 每个数字后面写清"这是从哪来的"（内核 / 审计 / 状态文件），避免被当成监控大盘；
//   - 不出现具体 allow IP、不出现令牌、不出现容器名（除非 schedule 明确 include_names）。

package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"secops/internal/fw"
)

// RenderOpts 控制渲染细节。
type RenderOpts struct {
	// Trigger 说明这份报告是计划触发、手工触发还是补发
	Trigger string
	// Loc 用于时间展示
	Loc *time.Location
	// Catchup 时为 true，报告头会注明"补发"
	Catchup bool
}

// Title 返回报告标题。
func Title(s Snapshot, loc *time.Location) string {
	name := map[Kind]string{Daily: "日报", Weekly: "周报", Monthly: "月报"}[s.Kind]
	return fmt.Sprintf("secops %s · %s", name, s.Window.Label)
}

// Subject 返回邮件主题（不超过 78 字符，避免被客户端截断）。
func Subject(s Snapshot, sched Schedule) string {
	pre := strings.TrimSpace(sched.Subject)
	name := map[Kind]string{Daily: "日报", Weekly: "周报", Monthly: "月报"}[s.Kind]
	if pre == "" {
		pre = "[secops] " + name
	}
	sub := fmt.Sprintf("%s %s %s", pre, s.Host.Hostname, s.Window.Key)
	if len([]rune(sub)) > 78 {
		sub = string([]rune(sub)[:78])
	}
	return sub
}

// Markdown 渲染完整报告。
func Markdown(s Snapshot, sched Schedule, o RenderOpts) string {
	loc := o.Loc
	if loc == nil {
		loc = time.Local
	}
	var b strings.Builder
	title := Title(s, loc)
	b.WriteString("# " + title + "\n\n")
	if o.Catchup {
		b.WriteString("> 补发：这份报告对应的触发点已经过去一段时间（daemon 可能停过），数据仍按原窗口统计。\n\n")
	}

	// 1) 结论先行
	b.WriteString("## 一句话结论\n\n")
	if len(s.Findings) == 0 {
		b.WriteString("本窗口没有需要人工处理的事项。\n\n")
	} else {
		top := s.Findings
		if len(top) > 4 {
			top = top[:4]
		}
		for _, f := range top {
			b.WriteString(fmt.Sprintf("- **%s** %s —— %s\n", levelCN(f.Level), f.Title, f.Detail))
		}
		b.WriteString("\n")
	}

	// 2) 关键指标
	b.WriteString("## 关键指标\n\n")
	b.WriteString("| 指标 | 值 | 口径 |\n|---|---|---|\n")
	row := func(k, v, src string) { b.WriteString(fmt.Sprintf("| %s | %s | %s |\n", k, v, src)) }
	row("主机", s.Host.Hostname, fmt.Sprintf("kernel %s / uptime %s / load %s", s.Host.Kernel, s.Host.Uptime, s.Host.Load))
	row("窗口", fmt.Sprintf("%s → %s", s.Window.Start.Format("2006-01-02 15:04"), s.Window.End.Format("2006-01-02 15:04")), loc.String())
	if s.FW.NftBin == "" {
		row("防火墙", "本机无 nft", "后端探测")
	} else {
		state := "表缺失"
		if s.FW.TablePresent {
			state = "存在"
		}
		row("防火墙", fmt.Sprintf("inet %s %s / 规则 %d 条", s.FW.Table, state, s.FW.Rules), "内核实测")
		row("拦截量", fmt.Sprintf("%d 包 / %s", s.FW.Packets, humanBytes(s.FW.Bytes)), "nft counter（累计，非窗口增量）")
	}
	row("窗口内变更", fmt.Sprintf("apply %d / confirm %d / rollback %d", s.Audit.Apply, s.Audit.Confirm, s.Audit.Rollback), "审计事件")
	row("审计链", auditLine(s.Audit), "audit verify 全量")
	row("待确认建议", fmt.Sprintf("open %d（高危 %d）/ accepted %d / dismissed %d",
		s.Suggest.Open, s.Suggest.HighOpen, s.Suggest.Accepted, s.Suggest.Dismissed), "suggestions.json")
	if s.Docker.Installed {
		row("容器", fmt.Sprintf("%d 个运行中 / 对外发布端口 %d 个", s.Docker.Containers, s.Docker.PublicPorts), "docker ps")
		row("网桥对照", fmt.Sprintf("策略 %d / 失效 %d / 未纳入 %d",
			s.Policy.DockerIfaces+s.Policy.ExtraIfaces-s.Policy.DropIfaces, len(s.Docker.Stale), len(s.Docker.Missing)), "策略 ⊕ overlay vs /sys/class/net")
	} else {
		row("容器", "未安装 docker", "docker CLI 探测")
	}
	row("隔离区", fmt.Sprintf("%d 文件 / %s", s.Quar.Files, humanBytes(s.Quar.Bytes)), "目录扫描")
	b.WriteString("\n")

	// 3) 安全工作统计
	b.WriteString("## 安全工作统计\n\n")
	sec := s.SecStat
	if sec.Bans == 0 && sec.ScanDetects == 0 && sec.CrawlerDetects == 0 &&
		sec.AVScans == 0 && sec.AVDetects == 0 && sec.IntelSyncs == 0 {
		b.WriteString("本窗口没有记录到安全工作事件（拦截、扫描、发现、情报同步均为 0）。\n\n")
	} else {
		b.WriteString("| 事项 | 次数 | 去重 IP | 口径 |\n|---|---|---|---|\n")
		row := func(k, v, ips, src string) {
			b.WriteString(fmt.Sprintf("| %s | %s | %s | %s |\n", k, v, ips, src))
		}
		row("拦截攻击（fail2ban 封禁）", fmt.Sprintf("%d 次", sec.Bans), fmt.Sprintf("%d 个", sec.BanIPs), "fail2ban.log 封禁事件")
		row("可疑扫描", fmt.Sprintf("%d 次", sec.ScanDetects), fmt.Sprintf("%d 个", sec.ScanIPs), "scanwatch 审计（kind=scan）")
		row("恶意爬虫/节奏异常", fmt.Sprintf("%d 次", sec.CrawlerDetects), fmt.Sprintf("%d 个", sec.CrawlerIPs), "scanwatch 审计（kind=rhythm）")
		row("防病毒扫描", fmt.Sprintf("%d 轮", sec.AVScans), "-", "av.scan 审计")
		row("防病毒发现问题", fmt.Sprintf("%d 次", sec.AVDetects), "-", "av.detect 审计")
		row("情报同步", fmt.Sprintf("%d 轮", sec.IntelSyncs), "-", "intel.sync 审计")
		if sec.BanErr != "" {
			b.WriteString("\n- **封禁统计读取异常**：" + sec.BanErr + "\n")
		}
		b.WriteString("\n")
	}

	// 4) 防火墙细节
	if s.FW.NftBin != "" {
		b.WriteString("## 防火墙\n\n")
		b.WriteString(fmt.Sprintf("- 后端：%s（管理器 %s）；secops 只维护自己的 `inet %s`，不接管默认策略。\n",
			emptyDash(s.FW.Backend), emptyDash(s.FW.Manager), s.FW.Table))
		if s.FW.Error != "" {
			b.WriteString("- **读取异常**：" + s.FW.Error + "\n")
		}
		if !s.FW.TablePresent {
			b.WriteString("- 表 `inet " + s.FW.Table + "` 不在内核里：没有 counter 可看。是「从没应用过」还是「被清掉了」见「需要处理」里的判断。\n")
		}
		if len(s.FW.Counters) > 0 {
			b.WriteString("- 命中 TOP（按包数，累计值）：\n\n")
			b.WriteString("| 集合/规则 | 包 | 字节 |\n|---|---|---|\n")
			for _, c := range topCounters(s.FW.Counters, 5) {
				name := c.Set
				if name == "" {
					name = "（匿名规则）"
				}
				b.WriteString(fmt.Sprintf("| %s | %d | %s |\n", name, c.Packets, humanBytes(c.Bytes)))
			}
			b.WriteString("\n")
		}
	}

	// 5) 策略规模
	b.WriteString("## 策略规模（只出计数，不出地址）\n\n")
	if !s.Policy.BasePresent {
		b.WriteString("- " + strings.Join(s.Policy.Notes, "；") + "\n\n")
	} else {
		b.WriteString(fmt.Sprintf("- 白名单 %d 条 / 手工黑名单 %d 条 / GeoIP 维度 %d 条；`allow_only=%v`\n",
			s.Policy.Allow, s.Policy.ManualDeny, s.Policy.Geo, s.Policy.AllowOnly))
		b.WriteString(fmt.Sprintf("- 端口：deny_ports %d 条 / allow_ports %d 条（allow_ports 的源地址空则回退全局白名单）\n",
			s.Policy.DenyPorts, s.Policy.AllowPorts))
		b.WriteString(fmt.Sprintf("- docker 段：%v，声明网桥 %d 个；overlay：extra_ifaces %d / drop_ifaces %d\n",
			s.Policy.DockerOn, s.Policy.DockerIfaces, s.Policy.ExtraIfaces, s.Policy.DropIfaces))
		for _, n := range s.Policy.Notes {
			b.WriteString("- " + n + "\n")
		}
		if s.Policy.Error != "" {
			b.WriteString("- **策略解析异常**：" + s.Policy.Error + "\n")
		}
		b.WriteString("\n")
	}

	// 6) 容器与网桥
	if s.Docker.Installed {
		b.WriteString("## 容器与网桥\n\n")
		b.WriteString(fmt.Sprintf("- docker：可达 %v / 版本 %s / 网桥 %d / CNI %d / host 网络容器 %d\n",
			s.Docker.Reachable, emptyDash(s.Docker.Version), s.Docker.Ifaces, s.Docker.CNI, s.Docker.HostNetwork))
		if len(s.Docker.Stale) > 0 {
			b.WriteString("- 失效网桥（策略里写着、主机上已不存在）：" + strings.Join(s.Docker.Stale, "、") + "\n")
		}
		if len(s.Docker.Missing) > 0 {
			b.WriteString("- 未纳管网桥（主机上存在、策略里没写）：" + strings.Join(s.Docker.Missing, "、") + "\n")
		}
		for _, w := range s.Docker.Warnings {
			b.WriteString("- 提示：" + w + "\n")
		}
		b.WriteString("\n")
	}

	// 7) 待确认建议
	if s.Suggest.ByKind != nil && len(s.Suggest.ByKind) > 0 {
		b.WriteString("## 待确认建议\n\n")
		var kinds []string
		for k := range s.Suggest.ByKind {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		for _, k := range kinds {
			b.WriteString(fmt.Sprintf("- %s：%d 条\n", kindLabel(k), s.Suggest.ByKind[k]))
		}
		for _, t := range s.Suggest.TopOpen {
			b.WriteString(fmt.Sprintf("- 待处理：%s\n", t))
		}
		b.WriteString("- 建议条数按「端口去重」：同一端口的 `0.0.0.0` 与 `[::]` 只算一条，所以会比 `docker ps` 的发布端口数少。\n")
		b.WriteString("\n")
	}

	// 8) 审计
	b.WriteString("## 审计\n\n")
	b.WriteString(fmt.Sprintf("- 窗口内事件 %d 条，失败 %d 条；链校验：%s\n", s.Audit.InWindow, s.Audit.Failures, auditLine(s.Audit)))
	if len(s.Audit.ByAction) > 0 {
		var acts []string
		for a := range s.Audit.ByAction {
			acts = append(acts, a)
		}
		sort.Slice(acts, func(i, j int) bool { return s.Audit.ByAction[acts[i]] > s.Audit.ByAction[acts[j]] })
		var parts []string
		for i, a := range acts {
			if i >= 8 {
				parts = append(parts, "…")
				break
			}
			parts = append(parts, fmt.Sprintf("%s %d", a, s.Audit.ByAction[a]))
		}
		b.WriteString("- 动作分布：" + strings.Join(parts, "、") + "\n")
	}
	b.WriteString("\n")

	// 9) 需要处理（完整列表）
	if len(s.Findings) > 0 {
		b.WriteString("## 需要处理\n\n")
		b.WriteString("| 级别 | 事项 | 说明 |\n|---|---|---|\n")
		for _, f := range s.Findings {
			b.WriteString(fmt.Sprintf("| %s | %s | %s |\n", levelCN(f.Level), f.Title, escapeCell(f.Detail)))
		}
		b.WriteString("\n")
	}

	// 10) 口径
	b.WriteString("## 口径与未覆盖\n\n")
	for _, g := range s.Gaps {
		b.WriteString("- " + g + "\n")
	}
	b.WriteString(fmt.Sprintf("- 生成时间 %s；触发方式 %s。\n", s.GeneratedAt.In(loc).Format("2006-01-02 15:04:05 -07:00"), emptyDash(o.Trigger)))
	b.WriteString("\n---\n\n本报告由 secops 自动生成，只读统计，不含任何策略变更动作。\n")
	return b.String()
}

func levelCN(l string) string {
	switch l {
	case "high":
		return "高"
	case "medium":
		return "中"
	case "low":
		return "低"
	}
	return l
}

func auditLine(a AuditStat) string {
	if a.ChainMissing {
		return "尚无审计日志（还没有任何变更记录）"
	}
	if a.ChainOK {
		return fmt.Sprintf("正常（共 %d 条）", a.ChainLen)
	}
	return "断裂：" + emptyDash(a.ChainErr)
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func escapeCell(s string) string { return strings.ReplaceAll(s, "|", "\\|") }

// topCounters 取包数最多的前 n 条，供报告里的"命中最多的规则"用。
func topCounters(in []fw.Counter, n int) []fw.Counter {
	cp := append([]fw.Counter{}, in...)
	sort.SliceStable(cp, func(i, j int) bool { return cp[i].Packets > cp[j].Packets })
	if len(cp) > n {
		cp = cp[:n]
	}
	return cp
}

func humanBytes(b int64) string {
	if b < 1024 {
		return fmt.Sprintf("%d B", b)
	}
	units := []string{"KB", "MB", "GB", "TB"}
	v := float64(b)
	for _, u := range units {
		v /= 1024
		if v < 1024 {
			if v < 10 {
				return fmt.Sprintf("%.1f %s", v, u)
			}
			return fmt.Sprintf("%.0f %s", v, u)
		}
	}
	return fmt.Sprintf("%.0f PB", v/1024)
}
