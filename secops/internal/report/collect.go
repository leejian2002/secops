// collect.go 把散落在状态文件、内核与审计日志里的事实收拢成一份快照。
//
// 只读纪律：本文件不写任何文件、不调用 nft 变更、不触发 apply。
// 权限纪律：读内核需要 root/CAP_NET_ADMIN；拿不到时把错误写进 Error 字段并继续出报告，
// 而不是整个生成失败——运维最需要看到的恰恰是"这台机器现在读不到内核信息"。

package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/docker"
	"secops/internal/f2b"
	"secops/internal/fw"
	"secops/internal/policy"
	"secops/internal/suggest"
)

// Snapshot 是一份报告的原始数据。
type Snapshot struct {
	Kind        Kind      `json:"kind"`
	Window      Window    `json:"window"`
	Trigger     time.Time `json:"trigger"`
	GeneratedAt time.Time `json:"generated_at"`
	Host        HostStat
	FW          FWStat
	Policy      PolicyStat
	Suggest     SuggestStat
	Docker      DockerStat
	Audit       AuditStat
	SecStat     SecStat
	Quar        QuarStat
	Intel       IntelStat
	Findings    []Finding `json:"findings"`
	Gaps        []string  `json:"gaps"`
}

// HostStat 是主机身份与运行状态。
type HostStat struct {
	Hostname string `json:"hostname"`
	Kernel   string `json:"kernel"`
	Uptime   string `json:"uptime"`
	Load     string `json:"load"`
}

// FWStat 是内核侧防火墙现状。
type FWStat struct {
	Backend      string `json:"backend"`
	Manager      string `json:"manager"`
	NftBin       string `json:"nft_bin"`
	Table        string `json:"table"`
	TablePresent bool   `json:"table_present"`
	// ActiveRuleset 表示本地有"上次成功应用的规则 dump"。它决定"表缺失"是
	// "该被巡检恢复的故障"还是"从没应用过"——两者严重程度完全不同。
	ActiveRuleset bool         `json:"active_ruleset"`
	Rules         int          `json:"rules"`
	Counters      []fw.Counter `json:"counters"`
	Packets       int64        `json:"packets"`
	Bytes         int64        `json:"bytes"`
	Error         string       `json:"error,omitempty"`
}

// PolicyStat 是"人的声明"的规模（刻意只出计数，不出具体 IP）。
type PolicyStat struct {
	BasePresent  bool     `json:"base_present"`
	Overlay      bool     `json:"overlay"`
	Allow        int      `json:"allow"`
	ManualDeny   int      `json:"manual_deny"`
	Geo          int      `json:"geo"`
	AllowOnly    bool     `json:"allow_only"`
	AllowPorts   int      `json:"allow_ports"`
	DenyPorts    int      `json:"deny_ports"`
	DockerOn     bool     `json:"docker_on"`
	DockerIfaces int      `json:"docker_ifaces"`
	ExtraIfaces  int      `json:"extra_ifaces"`
	DropIfaces   int      `json:"drop_ifaces"`
	Error        string   `json:"error,omitempty"`
	Notes        []string `json:"notes,omitempty"`
}

// SuggestStat 是待确认建议的状态分布。
type SuggestStat struct {
	Open      int            `json:"open"`
	Accepted  int            `json:"accepted"`
	Dismissed int            `json:"dismissed"`
	ByKind    map[string]int `json:"by_kind"`
	HighOpen  int            `json:"high_open"`
	TopOpen   []string       `json:"top_open,omitempty"`
	Error     string         `json:"error,omitempty"`
}

// DockerStat 是容器侧现状与网桥对照。
type DockerStat struct {
	Installed   bool     `json:"installed"`
	Reachable   bool     `json:"reachable"`
	Version     string   `json:"version"`
	Containers  int      `json:"containers"`
	Ifaces      int      `json:"ifaces"`
	CNI         int      `json:"cni"`
	HostNetwork int      `json:"host_network"`
	PublicPorts int      `json:"public_ports"`
	Stale       []string `json:"stale"`
	Missing     []string `json:"missing"`
	Warnings    []string `json:"warnings,omitempty"`
}

// AuditStat 是窗口内的审计事件统计 + 全量哈希链校验结果。
type AuditStat struct {
	InWindow int            `json:"in_window"`
	Failures int            `json:"failures"`
	ByAction map[string]int `json:"by_action"`
	ChainOK  bool           `json:"chain_ok"`
	// ChainMissing 表示 audit.jsonl 还不存在（新机器/从未变更过），这不是"断链"
	ChainMissing bool   `json:"chain_missing"`
	ChainLen     int    `json:"chain_len"`
	ChainErr     string `json:"chain_err,omitempty"`
	Apply        int    `json:"apply"`
	Confirm      int    `json:"confirm"`
	Rollback     int    `json:"rollback"`
}

// QuarStat 是隔离区占用。
type QuarStat struct {
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
}

// IntelStat 是情报源配置概况。
type IntelStat struct {
	Feeds   int `json:"feeds"`
	Enabled int `json:"enabled"`
}

// SecStat 是窗口内安全工作的统计：拦截、扫描、发现、情报同步等。
//
// 数据来源分两路：
//   - 拦截（封禁）来自 fail2ban.log（封禁事件不写审计，必须从日志数）；
//   - 可疑扫描/爬虫、防病毒扫描、发现问题、情报同步来自 audit.jsonl 的
//     scanwatch.detect / av.scan / av.detect / intel.sync 动作。
type SecStat struct {
	// 拦截（fail2ban 封禁）
	Bans   int    `json:"bans"`    // 窗口内封禁事件次数
	BanIPs int    `json:"ban_ips"` // 窗口内被封禁的去重 IP 数
	BanErr string `json:"ban_err,omitempty"`

	// 可疑扫描（scanwatch kind=scan）
	ScanDetects int `json:"scan_detects"`
	ScanIPs     int `json:"scan_ips"`

	// 恶意爬虫/节奏异常（scanwatch kind=rhythm）
	CrawlerDetects int `json:"crawler_detects"`
	CrawlerIPs     int `json:"crawler_ips"`

	// 防病毒
	AVScans   int `json:"av_scans"`   // 扫描轮数
	AVDetects int `json:"av_detects"` // 发现问题次数

	// 情报同步
	IntelSyncs int `json:"intel_syncs"`
}

// Finding 是一条"看到就该处理"的结论。Level: high|medium|low。
type Finding struct {
	Level  string `json:"level"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// Collect 采集快照。includeNames=false 时不把容器名/网桥名带进快照。
// ignoreIPs 是用户点过"忽略"的扫描源 IP，命中者不计入安全统计。
func Collect(cfg *config.Config, paths config.Paths, k Kind, w Window, now time.Time, includeNames bool, ignoreIPs map[string]bool) Snapshot {
	s := Snapshot{Kind: k, Window: w, Trigger: now.Truncate(time.Second), GeneratedAt: time.Now()}
	s.Host = collectHost()
	s.FW = collectFW(cfg, paths)
	s.Policy = collectPolicy(cfg, paths)
	s.Suggest = collectSuggest(cfg, paths, includeNames)
	s.Docker = collectDocker(paths, includeNames)
	s.Audit = collectAudit(paths, w, now, &s.SecStat, ignoreIPs)
	// 拦截统计来自 fail2ban.log（封禁事件不写审计，必须从日志数）。
	if total, ips, err := f2b.BansInWindow(cfg.F2B.LogPath, w.Start, w.End); err != nil {
		s.SecStat.BanErr = err.Error()
	} else {
		s.SecStat.Bans = total
		s.SecStat.BanIPs = ips
	}
	s.Quar = collectQuar(cfg)
	s.Intel = IntelStat{Feeds: len(cfg.Intel.Feeds)}
	for _, f := range cfg.Intel.Feeds {
		if f.Enabled {
			s.Intel.Enabled++
		}
	}
	s.Findings = findings(s)
	s.Gaps = gaps(s)
	return s
}

func collectHost() HostStat {
	h := HostStat{Hostname: "unknown", Kernel: "unknown", Uptime: "unknown", Load: "unknown"}
	if n, err := os.Hostname(); err == nil {
		h.Hostname = n
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		h.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		f := strings.Fields(string(b))
		if len(f) > 0 {
			if sec, err := strconv.ParseFloat(f[0], 64); err == nil {
				h.Uptime = humanDuration(time.Duration(sec) * time.Second)
			}
		}
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		parts := strings.Fields(string(b))
		if len(parts) >= 3 {
			h.Load = strings.Join(parts[:3], " ")
		}
	}
	return h
}

func humanDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd%dh", int(d.Hours())/24, int(d.Hours())%24)
}

func collectFW(cfg *config.Config, paths config.Paths) FWStat {
	b := fw.Probe()
	st := FWStat{
		Backend: b.Kind, Manager: b.Manager, NftBin: b.NftBin,
		Table: cfg.Firewall.Table,
	}
	if _, _, ok := fw.LoadActive(paths.StateDir); ok {
		st.ActiveRuleset = true
	}
	if b.NftBin == "" {
		st.Error = "未找到 nft 可执行文件：内核侧状态未知（这不是故障，是这台机器没有 nftables 后端）"
		return st
	}
	st.TablePresent = fw.TableExists(cfg.Firewall.Table)
	if !st.TablePresent {
		return st
	}
	cs, err := fw.ReadCounters(cfg.Firewall.Table)
	if err != nil {
		st.Error = "读取计数器失败（需要 root/CAP_NET_ADMIN？）: " + err.Error()
		return st
	}
	st.Counters = cs
	for _, c := range cs {
		st.Packets += c.Packets
		st.Bytes += c.Bytes
	}
	st.Rules = countRules(cfg.Firewall.Table)
	return st
}

// countRules 数一遍规则行（不含 chain 声明与括号）。
func countRules(table string) int {
	out, err := fw.Exec("nft", "list", "table", "inet", table)
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "table ") || strings.HasPrefix(l, "chain ") ||
			l == "}" || strings.HasPrefix(l, "type ") || strings.HasPrefix(l, "policy ") {
			continue
		}
		n++
	}
	return n
}

func collectPolicy(cfg *config.Config, paths config.Paths) PolicyStat {
	ps := PolicyStat{}
	base := filepath.Join(paths.PolicyDir, "fw.json")
	sp, err := policy.Load(base)
	if err != nil {
		if os.IsNotExist(err) {
			ps.Notes = append(ps.Notes, "policy/fw.json 不存在：这台机器还没有声明策略")
			return ps
		}
		ps.Error = err.Error()
		return ps
	}
	ps.BasePresent = true
	ps.Allow = len(sp.Allow)
	ps.ManualDeny = len(sp.ManualDeny)
	ps.Geo = len(sp.Geo)
	ps.AllowOnly = sp.AllowOnly
	ps.AllowPorts = len(sp.AllowPorts)
	ps.DenyPorts = len(sp.DenyPorts)
	ps.DockerOn = sp.Docker.Enabled
	ps.DockerIfaces = len(sp.Docker.Ifaces)

	ov, err := policy.LoadOverlay(policy.OverlayPath(paths.PolicyDir))
	if err != nil {
		ps.Error = "overlay 解析失败: " + err.Error()
		return ps
	}
	ps.Overlay = ov.UpdatedAt != (time.Time{})
	ps.ExtraIfaces = len(ov.ExtraIfaces)
	ps.DropIfaces = len(ov.DropIfaces)
	if ps.Overlay {
		ps.Notes = append(ps.Notes, fmt.Sprintf("overlay 增量：deny_ports %d / allow_ports %d / extra_ifaces %d / drop_ifaces %d / enable_docker %v",
			len(ov.DenyPorts), len(ov.AllowPorts), len(ov.ExtraIfaces), len(ov.DropIfaces), ov.EnableDocker))
	}
	return ps
}

func collectSuggest(cfg *config.Config, paths config.Paths, includeNames bool) SuggestStat {
	ss := SuggestStat{ByKind: map[string]int{}}
	st, err := suggest.LoadStore(suggest.Path(paths.StateDir))
	if err != nil {
		ss.Error = err.Error()
		return ss
	}
	var open []suggest.Item
	for _, it := range st.Items {
		switch it.Status {
		case suggest.StatusAccepted:
			ss.Accepted++
		case suggest.StatusDismissed:
			ss.Dismissed++
		default:
			ss.Open++
			open = append(open, it)
			if it.Severity == "high" {
				ss.HighOpen++
			}
			ss.ByKind[it.Kind]++
		}
	}
	sort.SliceStable(open, func(i, j int) bool {
		ri, rj := rank(open[i].Severity), rank(open[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return open[i].FirstSeen.Before(open[j].FirstSeen)
	})
	for i, it := range open {
		if i >= 5 {
			break
		}
		if includeNames {
			ss.TopOpen = append(ss.TopOpen, fmt.Sprintf("%s（%s）", it.Title, it.ID))
		} else {
			ss.TopOpen = append(ss.TopOpen, fmt.Sprintf("%s %s（%s）", it.Severity, kindLabel(it.Kind), it.ID))
		}
	}
	return ss
}

func rank(sev string) int {
	switch sev {
	case "high":
		return 0
	case "medium":
		return 1
	}
	return 2
}

func kindLabel(k string) string {
	switch k {
	case suggest.KindPublicPort:
		return "对外发布端口"
	case suggest.KindHostNetwork:
		return "host 网络容器"
	case suggest.KindNewIface:
		return "未纳管网桥"
	case suggest.KindCNIIface:
		return "CNI 设备"
	case suggest.KindStaleIface:
		return "失效网桥"
	}
	return k
}

func collectDocker(paths config.Paths, includeNames bool) DockerStat {
	info := docker.Detect()
	ds := DockerStat{
		Installed: info.Installed, Reachable: info.Reachable, Version: info.Version,
		Containers: info.Containers, Ifaces: len(info.Ifaces), CNI: len(info.CNIIfaces),
		HostNetwork: len(info.HostNetwork),
	}
	ds.PublicPorts = len(info.PublicPorts())
	ds.Warnings = info.Warnings

	sp, err := policy.LoadMerged(filepath.Join(paths.PolicyDir, "fw.json"), policy.OverlayPath(paths.PolicyDir))
	if err != nil {
		// 策略读不到时不能"跳过对照"——那样会输出"未纳入 0"，让人以为网桥都纳管了。
		// 如实按"无声明策略"计算：主机上所有网桥都算未纳入。
		ds.Warnings = append(ds.Warnings, "策略不可用（"+err.Error()+"）：网桥对照按「无声明策略」计算")
		sp = policy.Spec{}
	}
	v := suggest.ViewIface(sp, info)
	if includeNames {
		ds.Stale = v.Stale
		ds.Missing = v.Missing
	} else {
		ds.Stale = anonymize(v.Stale, "失效网桥")
		ds.Missing = anonymize(v.Missing, "未纳管网桥")
	}
	return ds
}

// anonymize 在"不外泄名字"模式下把网桥名换成序号，但保留数量（数量本身就是结论）。
func anonymize(in []string, prefix string) []string {
	out := make([]string, 0, len(in))
	for i := range in {
		out = append(out, fmt.Sprintf("%s#%d", prefix, i+1))
	}
	return out
}

func collectAudit(paths config.Paths, w Window, now time.Time, sec *SecStat, ignoreIPs map[string]bool) AuditStat {
	as := AuditStat{ByAction: map[string]int{}}
	secScanIPs := map[string]struct{}{}
	secCrawlerIPs := map[string]struct{}{}
	if _, err := os.Stat(paths.AuditPath); err != nil {
		if os.IsNotExist(err) {
			// 没有审计日志 ≠ 审计链断裂：新机器或从未做过变更时它本来就不存在。
			as.ChainOK = true
			as.ChainMissing = true
			return as
		}
	}
	n, err := audit.Verify(paths.AuditPath)
	as.ChainLen = n
	if err != nil {
		as.ChainOK = false
		as.ChainErr = err.Error()
	} else {
		as.ChainOK = true
	}

	f, err := os.Open(paths.AuditPath)
	if err != nil {
		return as
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e struct {
			TS     string `json:"ts"`
			Action string `json:"action"`
			Result string `json:"result"`
			Target string `json:"target"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, e.TS)
		if err != nil {
			ts, err = time.Parse(time.RFC3339, e.TS)
			if err != nil {
				continue
			}
		}
		if ts.Before(w.Start) || !ts.Before(w.End) {
			continue
		}
		as.InWindow++
		as.ByAction[e.Action]++
		if e.Result != "" && e.Result != "ok" {
			as.Failures++
		}
		switch {
		case strings.HasPrefix(e.Action, "fw.apply"):
			as.Apply++
		case strings.HasPrefix(e.Action, "fw.confirm"):
			as.Confirm++
		case strings.HasPrefix(e.Action, "fw.rollback"):
			as.Rollback++
		}
		// 安全工作统计：scanwatch.detect 按 detail.kind 区分可疑扫描(scan)与
		// 恶意爬虫/节奏异常(rhythm)；target 字段是脱敏 IP，用于去重。
		if e.Action == "scanwatch.detect" && e.Target != "" {
			var det struct {
				Kind string `json:"kind"`
				IP   string `json:"ip"`
			}
			if json.Unmarshal([]byte(e.Detail), &det) == nil {
				// 用户在扫描事件上点了"忽略"的 IP，不再计入日报/周报安全统计，
				// 否则忽略后仍会在报告邮件里看到该 IP。
				if det.IP != "" && ignoreIPs[det.IP] {
					continue
				}
				if det.Kind == "rhythm" {
					sec.CrawlerDetects++
					secCrawlerIPs[e.Target] = struct{}{}
				} else {
					sec.ScanDetects++
					secScanIPs[e.Target] = struct{}{}
				}
			}
		} else {
			switch e.Action {
			case "av.scan":
				sec.AVScans++
			case "av.detect":
				sec.AVDetects++
			case "intel.sync":
				sec.IntelSyncs++
			}
		}
	}
	sec.ScanIPs = len(secScanIPs)
	sec.CrawlerIPs = len(secCrawlerIPs)
	return as
}

func collectQuar(cfg *config.Config) QuarStat {
	qs := QuarStat{}
	dir := cfg.AV.QuarantineDir
	if dir == "" {
		return qs
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return qs
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		qs.Files++
		if fi, err := e.Info(); err == nil {
			qs.Bytes += fi.Size()
		}
	}
	return qs
}

// findings 把"事实"翻译成"该不该动手"。
func findings(s Snapshot) []Finding {
	var fs []Finding
	add := func(level, title, detail string) {
		fs = append(fs, Finding{Level: level, Title: title, Detail: detail})
	}
	if !s.Audit.ChainOK && s.Audit.ChainErr != "" {
		add("high", "审计哈希链断裂", s.Audit.ChainErr+"：先查是谁改了 audit.jsonl，再谈其它结论")
	}
	if s.Audit.Failures > 0 {
		add("medium", fmt.Sprintf("窗口内有 %d 条失败动作", s.Audit.Failures), "失败动作多数是 apply 被冲突拒绝或投递失败，逐条看 detail")
	}
	if s.Docker.PublicPorts > 0 {
		add("high", fmt.Sprintf("%d 个对外发布端口", s.Docker.PublicPorts), "这些端口经 DNAT 走 forward 链，宿主 input 链看不到；确认是否都在 deny_ports 或明确知情")
	}
	if len(s.Docker.Missing) > 0 {
		add("high", fmt.Sprintf("%d 个网桥未纳入治理", len(s.Docker.Missing)), "docker 网络重建会产生新网桥，旧规则永不命中 → 在管理台点「纳入新网桥」")
	}
	if len(s.Docker.Stale) > 0 {
		add("medium", fmt.Sprintf("%d 个失效网桥仍写在策略里", len(s.Docker.Stale)), "规则还在但不命中，容易让人误判治理范围 → 点「清理失效网桥」")
	}
	if s.Suggest.HighOpen > 0 {
		add("medium", fmt.Sprintf("%d 条高危建议待确认", s.Suggest.HighOpen), "建议不会自己改规则，也不会过期；要么接受（走 60s 窗口），要么 dismiss 并写理由")
	}
	if !s.FW.TablePresent && s.FW.Error == "" && s.FW.NftBin != "" {
		if s.FW.ActiveRuleset {
			add("high", "规则表不在内核里", "本地有上次应用的规则 dump，但内核里没有这张表：重启丢规则或被人手工清掉了，daemon 巡检应在 30s 内恢复")
		} else {
			add("medium", "尚未应用过任何规则", "active.nft 不存在：这台机器只装没配，或从未成功 apply 过；此时 secops 没有在保护任何东西")
		}
	}
	if s.FW.Error != "" {
		if s.FW.NftBin == "" {
			add("low", "本机没有 nftables", "这台机器没有 nft 后端，防火墙一节为空不代表没有防护；装好后端后再看这份报告")
		} else {
			add("medium", "内核侧读不到", s.FW.Error+"：报告里防火墙部分可能是空的，别当成“没有拦截”")
		}
	}
	if s.Policy.BasePresent && s.Policy.Allow == 0 {
		add("high", "白名单为空", "allow 为空时任何误配的 allow_only 都会直接切断管理通道（自锁）")
	}
	if s.Audit.ChainMissing {
		add("low", "还没有审计日志", "audit.jsonl 不存在说明这台机器还没做过任何变更；第一次 apply 后才会开始记账")
	}
	if s.Audit.InWindow == 0 && !s.Audit.ChainMissing {
		add("low", "窗口内没有任何审计事件", "可能确实没变更，也可能 daemon 停了；看一眼 systemctl status secopsd")
	}
	sort.SliceStable(fs, func(i, j int) bool { return rank(fs[i].Level) < rank(fs[j].Level) })
	return fs
}

// gaps 显式声明"这份报告没覆盖什么"，防止被当成全量监控报表。
func gaps(s Snapshot) []string {
	g := []string{
		"数据来源：本地状态文件（policy/overlay/suggestions/pending）+ audit.jsonl + 内核计数器，不采集业务流量，不做时序存储。",
		"nft counter 是「最近一次 apply 起算」的累计值，不是本窗口增量；窗口内变更量看审计事件计数。",
		"周报/月报是「窗口内审计事件 + 当前快照」的汇总，不是逐日趋势（没有历史采样库）。",
	}
	if !s.Docker.Reachable {
		g = append(g, "docker 不可达（未安装或无 socket 权限）：容器、网桥、发布端口三节不可信。")
	}
	if s.Quar.Files == 0 && s.Quar.Bytes == 0 {
		g = append(g, "隔离区为空或目录不可读；AV 的处置结果未纳入本报告。")
	}
	if s.FW.NftBin == "" {
		g = append(g, "本机没有 nft：防火墙一节为空，不代表没有防护。")
	}
	if s.Audit.ChainMissing {
		g = append(g, "audit.jsonl 尚不存在：窗口内事件数为 0 是因为还没有任何变更记录，不是“采集失败”。")
	}
	return g
}
