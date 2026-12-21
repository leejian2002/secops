// Package policy 把声明式策略编译成 nftables 规则集，并负责"变更事务"：
// 校验 → 冲突检查 → 应用 → 落盘待确认 → 超时回滚。
//
// CLI 与 Web API 都走这里，避免两套变更逻辑出现行为不一致。
package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/docker"
	"secops/internal/fw"
	"secops/internal/netutil"
	"secops/internal/rollback"
)

// PortAllowSpec 是"某端口只允许这些源"的声明。
// CIDRs 为空时回退到全局 allow 集（常见用法：allow 里放运维 IP，这里只写端口）。
type PortAllowSpec struct {
	Port  int      `json:"port"`
	Proto string   `json:"proto"` // tcp|udp，省略按 tcp
	CIDRs []string `json:"cidrs,omitempty"`
	Note  string   `json:"note,omitempty"`
}

// PortDenySpec 是按目的端口的封禁。
type PortDenySpec struct {
	Port  int    `json:"port"`
	Proto string `json:"proto"`
	Note  string `json:"note,omitempty"`
}

// DockerSpec 是容器流量治理开关。
type DockerSpec struct {
	Enabled bool     `json:"enabled"`
	Ifaces  []string `json:"ifaces"` // 容器网桥名，空则尝试自动发现
	// EgressDeny 用指针是为了区分"未写"与"显式 false"；默认 true。
	EgressDeny *bool `json:"egress_deny,omitempty"`
	// DenyForwardPorts 为 true 时，deny_ports 同时作用于"DNAT 后走 forward"的容器发布端口。
	// 默认 false：只封宿主 input，不改变既有部署的连通性。
	DenyForwardPorts bool `json:"deny_forward_ports,omitempty"`
}

// Spec 是 fw 策略文件的内容（etc/policy/fw.json）。
type Spec struct {
	Table      string   `json:"table"`
	Allow      []string `json:"allow"`
	ManualDeny []string `json:"manual_deny"`
	Geo        []string `json:"geo"`
	// AllowEntries / DenyEntries 是条目级来源条件（CIDR/国家/ASN）。
	// 与上面的纯 CIDR 列表并存：旧配置原样可用，新配置可以写"按国家/ASN"。
	AllowEntries []SourceEntry   `json:"allow_entries,omitempty"`
	DenyEntries  []SourceEntry   `json:"deny_entries,omitempty"`
	GeoMode      string          `json:"geo_mode"`   // deny-only | allow-only
	AllowOnly    bool            `json:"allow_only"` // true = 只允许 allow 集，其余丢弃
	AllowPorts   []PortAllowSpec `json:"allow_ports,omitempty"`
	DenyPorts    []PortDenySpec  `json:"deny_ports,omitempty"`
	Docker       DockerSpec      `json:"docker,omitempty"`
}

// Compiled 是编译结果。
type Compiled struct {
	RS              fw.Ruleset
	AllowCoversDeny []netutil.Conflict
	DenyCoversAllow []netutil.Conflict
	Warnings        []string
}

// Blocking 判断是否存在"必须阻断应用"的冲突（黑名单盖住白名单）。
func (c Compiled) Blocking() bool { return len(c.DenyCoversAllow) > 0 }

// Load 读取策略文件。
func Load(path string) (Spec, error) {
	var s Spec
	b, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("策略文件解析失败 %s: %w", path, err)
	}
	return s, nil
}

// Compile 解析 → 聚合 → 冲突检查。不做任何系统变更，可安全用于预览。
// 不带 GeoIP 索引：只适用于没有 allow_entries / deny_entries 的旧策略。
func Compile(s Spec, defaultTable string) (Compiled, error) {
	return CompileWithGeo(s, defaultTable, NewGeoIndex())
}

// CompileWithGeo 同 Compile，但会用 idx 展开条目里的国家/ASN。
// 引用了库里没有的国家/ASN 时返回错误——绝不静默生成空集合。
func CompileWithGeo(s Spec, defaultTable string, idx GeoIndex) (Compiled, error) {
	var c Compiled
	if idx.Countries == nil || idx.ASNs == nil {
		idx = NewGeoIndex()
	}
	table := s.Table
	if table == "" {
		table = defaultTable
	}
	// 旧字段与新条目同时出现时，一律以条目为准：同一份数据不能两条路径都生效，
	// 否则界面删了条目、旧 CIDR 还在封，用户会以为“删了还在生效”。
	if len(s.AllowEntries) > 0 && len(s.Allow) > 0 {
		c.Warnings = append(c.Warnings, fmt.Sprintf(
			"策略里同时有 allow（%d 条旧 CIDR）与 allow_entries：已忽略旧 allow，只按条目执行；保存时管理台会自动清空旧字段", len(s.Allow)))
		s.Allow = nil
	}
	if len(s.DenyEntries) > 0 && len(s.ManualDeny) > 0 {
		c.Warnings = append(c.Warnings, fmt.Sprintf(
			"策略里同时有 manual_deny（%d 条旧 CIDR）与 deny_entries：已忽略旧 manual_deny，只按条目执行；保存时管理台会自动清空旧字段", len(s.ManualDeny)))
		s.ManualDeny = nil
	}
	allow, err := netutil.ParseList(s.Allow)
	if err != nil {
		return c, fmt.Errorf("allow 解析失败: %w", err)
	}
	deny, err := netutil.ParseList(s.ManualDeny)
	if err != nil {
		return c, fmt.Errorf("manual_deny 解析失败: %w", err)
	}

	geo, err := netutil.ParseList(s.Geo)
	if err != nil {
		return c, fmt.Errorf("geo 解析失败: %w", err)
	}

	// --- 条目级来源条件（CIDR/国家/ASN）---
	var allowEntries, allowASN, denyEntries, denyASN []netip.Prefix
	for i, e := range s.AllowEntries {
		src, err := idx.resolveEntry(e, "allow_entries", i)
		if err != nil {
			return c, err
		}
		allowEntries = append(allowEntries, src.plain...)
		allowASN = append(allowASN, src.asn...)
	}
	for i, e := range s.DenyEntries {
		src, err := idx.resolveEntry(e, "deny_entries", i)
		if err != nil {
			return c, err
		}
		denyEntries = append(denyEntries, src.plain...)
		denyASN = append(denyASN, src.asn...)
	}
	// 白名单条目单独成集（allow_geo/allow_asn），不再并入 allow4/6：
	// 否则同一批前缀会被渲染两次，计数也会翻倍。
	allowTotal := len(allow) + len(allowEntries) + len(allowASN)

	if s.AllowOnly && allowTotal == 0 {
		return c, fmt.Errorf("allow_only 已开启但 allow 为空（等价于拒绝所有入站），拒绝应用")
	}
	if s.AllowOnly && allowTotal < 2 {
		c.Warnings = append(c.Warnings, "allow_only 只配了 1 条白名单：这条地址失效将无法远程登录，请确认已保留应急通道")
	}
	// geo allow-only = "只允许这些国家"：把国家集合并入 allow，再由规则末尾丢弃其余
	if s.GeoMode == "allow-only" {
		allow = append(allow, geo...)
		geo = nil
	}

	allowAgg := netutil.Aggregate(allow)
	manualAgg := netutil.Aggregate(deny)
	denyAllAgg := netutil.Aggregate(append(append([]netip.Prefix{}, deny...), denyEntries...))
	geoAgg := netutil.Aggregate(geo)

	// 旧字段（allow vs manual_deny）保持原来的阻断语义；
	// 条目级白名单与黑名单重叠时白名单赢（accept 链 -200 先于 drop 链 -100），只提示不阻断。
	c.AllowCoversDeny, c.DenyCoversAllow = netutil.CheckConflicts(allowAgg, manualAgg)

	entryAllowAgg := netutil.Aggregate(append(append([]netip.Prefix{}, allowEntries...), allowASN...))
	if len(entryAllowAgg) > 0 && len(denyAllAgg) > 0 {
		aCover, dCover := netutil.CheckConflicts(entryAllowAgg, denyAllAgg)
		if n := len(aCover) + len(dCover); n > 0 {
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"白名单条目与黑名单有 %d 处重叠：白名单优先（accept 在 priority -200，drop 在 -100），重叠部分不会被封；要真正禁止请从白名单里移除", n))
		}
	}
	if len(denyASN) > 0 && len(allowAgg) > 0 {
		aCover, dCover := netutil.CheckConflicts(allowAgg, denyASN)
		if n := len(aCover) + len(dCover); n > 0 {
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"按 ASN 的封禁里有 %d 条网段同时落在白名单内：白名单优先，这些地址不会被封", n))
		}
	}

	av4, av6 := netutil.SplitFamilies(allowAgg)
	dv4, dv6 := netutil.SplitFamilies(manualAgg)
	gv4, gv6 := netutil.SplitFamilies(geoAgg)
	aeg4, aeg6 := netutil.SplitFamilies(netutil.Aggregate(allowEntries))
	aeas4, aeas6 := netutil.SplitFamilies(netutil.Aggregate(allowASN))
	deas4, deas6 := netutil.SplitFamilies(netutil.Aggregate(denyASN))
	// 条目里的 CIDR/国家并入 geo 封禁集；ASN 单独成集，命中计数才能区分来源。
	dev4, dev6 := netutil.SplitFamilies(netutil.Aggregate(denyEntries))
	gv4 = netutil.Aggregate(append(gv4, dev4...))
	gv6 = netutil.Aggregate(append(gv6, dev6...))

	// --- 端口级白名单（FR-14）---
	// 回退集合 = 旧 allow + 白名单条目展开后的前缀；迁移把旧 allow 折成条目后，
	// 这里仍然等价，不会因为“旧字段清空”而让端口白名单失去来源。
	portFallback := append(append([]netip.Prefix{}, allow...), allowEntries...)
	portFallback = append(portFallback, allowASN...)
	var portAllows []fw.PortAllow
	for i, pa := range s.AllowPorts {
		src := pa.CIDRs
		proto, err := normProto(pa.Proto)
		if err != nil {
			return c, fmt.Errorf("allow_ports[%d]: %w", i, err)
		}
		var ps []netip.Prefix
		if len(src) == 0 {
			// 回退全局白名单：这是最常用的写法，"22 端口只给白名单里的运维 IP"
			if len(portFallback) == 0 {
				return c, fmt.Errorf("allow_ports[%d] 未写 cidrs 且全局白名单为空：该端口将对所有人关闭，拒绝应用", i)
			}
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"端口 %d/%s 未指定 cidrs，已回退为全局白名单（%d 条）", pa.Port, proto, len(portFallback)))
			ps = append([]netip.Prefix{}, portFallback...)
		} else {
			ps, err = netutil.ParseList(src)
			if err != nil {
				return c, fmt.Errorf("allow_ports[%d] cidrs 解析失败: %w", i, err)
			}
		}
		agg := netutil.Aggregate(ps)
		// 端口白名单被黑名单覆盖同样致命：该源在此端口永远进不来
		aCover, dCover := netutil.CheckConflicts(agg, manualAgg)
		c.AllowCoversDeny = append(c.AllowCoversDeny, aCover...)
		c.DenyCoversAllow = append(c.DenyCoversAllow, dCover...)
		p4, p6 := netutil.SplitFamilies(agg)
		if len(p4) == 0 || len(p6) == 0 {
			missing := "IPv4"
			if len(p4) == 0 {
				missing = "IPv6"
			}
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"端口 %d/%s 的白名单只覆盖单一家族，%s 到该端口的流量不受限制；如需彻底限制请补齐双栈地址，或用 deny_ports 直接关端口",
				pa.Port, proto, missing))
		}
		portAllows = append(portAllows, fw.PortAllow{
			Proto: proto, Port: pa.Port, Prefix4: p4, Prefix6: p6, Note: pa.Note,
		})
	}
	var portDenies []fw.PortRule
	for i, pd := range s.DenyPorts {
		proto, err := normProto(pd.Proto)
		if err != nil {
			return c, fmt.Errorf("deny_ports[%d]: %w", i, err)
		}
		portDenies = append(portDenies, fw.PortRule{Proto: proto, Port: pd.Port, Note: pd.Note})
	}
	if len(portDenies) > 0 {
		c.Warnings = append(c.Warnings, "deny_ports 位于 priority -300 的端口守卫链，先于全局白名单执行：allow 内的地址访问这些端口同样会被丢弃")
	}

	// --- 容器（FR-25）---
	var dr *fw.DockerRules
	if s.Docker.Enabled {
		ifaces := s.Docker.Ifaces
		if len(ifaces) == 0 {
			ifaces = docker.DiscoverIfaces("/sys/class/net")
			if len(ifaces) == 0 {
				return c, fmt.Errorf("docker.enabled 已开启但 docker.ifaces 为空，且未发现容器网桥；请先执行 secops env 查看网桥名")
			}
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"docker.ifaces 未配置，已自动发现 %v；建议写入策略文件固化，避免网桥重建后漂移", ifaces))
		}
		egress := true
		if s.Docker.EgressDeny != nil {
			egress = *s.Docker.EgressDeny
		}
		dr = &fw.DockerRules{Ifaces: ifaces, AllowOnly: s.AllowOnly, EgressDeny: egress}
		if s.Docker.DenyForwardPorts {
			if len(portDenies) == 0 {
				c.Warnings = append(c.Warnings, "docker.deny_forward_ports 已开启但没有 deny_ports：不会产生转发侧封禁")
			} else {
				// 只对外部来源生效：同宿主容器互访由渲染层显式 accept 豁免。
				dr.PortDenies = portDenies
				c.Warnings = append(c.Warnings, fmt.Sprintf(
					"deny_ports 已覆盖容器转发（%d 个端口）：外部来源经 DNAT 后同样被丢弃；容器互访与宿主本机访问被显式放行", len(portDenies)))
			}
		}
		if s.AllowOnly {
			c.Warnings = append(c.Warnings, "allow_only 与 docker 同时开启：forward 白名单只作用于入向，容器→容器/容器→外网的出向不受限")
		}
		if s.Docker.EgressDeny == nil {
			c.Warnings = append(c.Warnings, "docker.egress_deny 未显式声明，默认按开启处理（封黑名单出向流量）")
		}
	}

	c.RS = fw.Ruleset{
		Table:  table,
		Allow4: av4, Allow6: av6,
		AllowGeo4: aeg4, AllowGeo6: aeg6,
		AllowASN4: aeas4, AllowASN6: aeas6,
		Manual4: dv4, Manual6: dv6,
		Geo4: gv4, Geo6: gv6,
		DenyASN4: deas4, DenyASN6: deas6,
		AllowOnly:  s.AllowOnly,
		PortAllows: portAllows,
		PortDenies: portDenies,
		Docker:     dr,
	}
	return c, nil
}

// normProto 归一协议名，省略按 tcp（端口白名单绝大多数是 TCP）。
func normProto(p string) (string, error) {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" {
		return "tcp", nil
	}
	if p != "tcp" && p != "udp" {
		return "", fmt.Errorf("proto 只支持 tcp|udp，收到 %q", p)
	}
	return p, nil
}

// alog 安全写审计：lg 为 nil 时静默跳过（便于单测直接调用 Apply）。
func alog(lg *audit.Log, e audit.Entry) {
	if lg == nil {
		return
	}
	_, _ = lg.Append(e)
}

// ApplyResult 是一次变更的结果（含待确认信息）。
type ApplyResult struct {
	Compiled   Compiled           `json:"compiled"`
	Fw         fw.Result          `json:"fw"`
	Pending    *rollback.Pending  `json:"pending,omitempty"`
	Superseded []netutil.Conflict `json:"superseded,omitempty"`
	// Warnings 是"应用成功但需要人知道"的副作用（例如落盘失败导致重启无法自动恢复）
	Warnings []string `json:"warnings,omitempty"`
}

// Apply 执行变更。dryRun=true 只渲染不落地。
//
// blocked 冲突（黑名单盖白名单）默认拒绝应用——这是最危险的配置错误。
func Apply(cfg *config.Config, paths config.Paths, c Compiled, actor, reason string, dryRun bool, lg *audit.Log) (ApplyResult, error) {
	res := ApplyResult{Compiled: c, Superseded: c.AllowCoversDeny}
	if c.Blocking() {
		return res, fmt.Errorf("存在 %d 条『黑名单覆盖白名单』的冲突，已拒绝应用（否则会失联）；请先修正策略", len(c.DenyCoversAllow))
	}
	// 已有未确认变更时不再拒绝：复用其基线快照（before 与目录），
	// 把新策略叠加上去，实现黑白名单都能连续添加、累积为一条待确认，
	// 且回滚仍回到第一次添加前的状态。
	var reuseSnap, baselineBefore string
	if p, ok, _ := rollback.ReadPending(paths.PendingPath); ok && time.Now().Before(p.Deadline) {
		reuseSnap = p.SnapshotID
		baselineBefore = readSnapshotBefore(paths.SnapDir, p.SnapshotID)
	}

	out, err := fw.Apply(c.RS, fw.ApplyOpts{
		Table:      c.RS.Table,
		SnapDir:    paths.SnapDir,
		Before:     baselineBefore,
		SnapshotID: reuseSnap,
		DryRun:     dryRun,
		Reason:     reason,
	})
	res.Fw = out
	if err != nil {
		alog(lg, audit.Entry{Actor: actor, Action: "fw.apply", Target: c.RS.Table, Result: "error",
			Detail: map[string]any{"reason": reason, "error": err.Error()}})
		return res, err
	}
	if dryRun {
		return res, nil
	}

	p := rollback.Pending{
		Token:      rollback.NewToken(),
		SnapshotID: out.SnapshotID,
		Table:      c.RS.Table,
		Reason:     reason,
		Actor:      actor,
		Created:    time.Now().UTC(),
		Deadline:   rollback.DeadlineAfter(time.Duration(cfg.Guard.ConfirmSeconds) * time.Second),
	}
	if err := rollback.WritePending(paths.PendingPath, p); err != nil {
		// 写不了待确认状态就不能算成功：立刻回滚，避免"已生效但无人看管"
		_ = fw.Rollback(paths.SnapDir, out.SnapshotID, c.RS.Table)
		return res, fmt.Errorf("无法写入待确认状态，已回滚: %w", err)
	}
	alog(lg, audit.Entry{Actor: actor, Action: "fw.apply", Target: c.RS.Table, Result: "ok",
		Detail: map[string]any{"reason": reason, "snapshot": out.SnapshotID, "counts": out.Counts,
			"confirm_deadline": p.Deadline.Format(time.RFC3339)}})
	// 落盘当前生效规则：reboot 后 nft 表消失，secopsd 靠这份 dump 恢复
	var dif []string
	if c.RS.Docker != nil {
		dif = c.RS.Docker.Ifaces
	}
	if _, err := fw.SaveActive(paths.StateDir, c.RS.Table, "apply", out.SnapshotID, dif, c.RS.AllowOnly, out.Counts); err != nil {
		res.Warnings = append(res.Warnings, "无法写入 active.nft（重启后无法自动恢复规则）: "+err.Error())
	}
	res.Pending = &p
	return res, nil
}

// readSnapshotBefore 读取已有快照的 before.nft；快照不存在或被清理时返回空。
func readSnapshotBefore(snapDir, snapshotID string) string {
	if snapshotID == "" {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(snapDir, snapshotID, "before.nft"))
	if err != nil {
		return ""
	}
	return string(b)
}

// Confirm 确认变更生效（取消自动回滚）。
func Confirm(paths config.Paths, token, actor string, lg *audit.Log) error {
	p, ok, err := rollback.ReadPending(paths.PendingPath)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("没有待确认的变更")
	}
	if p.Token != token {
		return fmt.Errorf("确认令牌不匹配")
	}
	if time.Now().After(p.Deadline) {
		return fmt.Errorf("确认窗口已过期（%s），请执行回滚后重新应用", p.Deadline.Format(time.RFC3339))
	}
	if err := rollback.ClearPending(paths.PendingPath); err != nil {
		return err
	}
	alog(lg, audit.Entry{Actor: actor, Action: "fw.confirm", Target: p.Table, Result: "ok",
		Detail: map[string]any{"snapshot": p.SnapshotID, "reason": p.Reason}})
	return nil
}

// Rollback 回到指定快照。
func Rollback(paths config.Paths, snapshotID, table, actor, why string, lg *audit.Log) error {
	if _, err := safeSnapshotID(snapshotID); err != nil {
		return err
	}
	// 快照里的表名是权威：CLI/Web 手工回滚传的是配置默认表名，
	// 与策略文件里的自定义表名不一致时会删错表。
	if t, err := fw.SnapshotTable(paths.SnapDir, snapshotID); err == nil && t != "" {
		table = t
	}
	if table == "" {
		table = "secops"
	}
	if err := fw.Rollback(paths.SnapDir, snapshotID, table); err != nil {
		alog(lg, audit.Entry{Actor: actor, Action: "fw.rollback", Target: table, Result: "error",
			Detail: map[string]any{"snapshot": snapshotID, "why": why, "error": err.Error()}})
		return err
	}
	// Web 策略编辑产生的快照带 policy.before.json：内核回滚后把 fw.json 一并恢复，
	// 避免"内核已回退、文件还是新策略"的长期漂移。其它来源的快照没有该文件，行为不变。
	if restored, rerr := restoreBasePolicy(paths, snapshotID); rerr != nil {
		alog(lg, audit.Entry{Actor: actor, Action: "fw.policy.restore", Target: BasePolicyName, Result: "error",
			Detail: map[string]any{"snapshot": snapshotID, "error": rerr.Error()}})
	} else if restored {
		alog(lg, audit.Entry{Actor: actor, Action: "fw.policy.restore", Target: BasePolicyName, Result: "ok",
			Detail: map[string]any{"snapshot": snapshotID}})
	}
	_ = rollback.ClearPending(paths.PendingPath)
	// 回滚后 active.nft 必须跟着内核走，否则下次重启会把已撤销的规则又装回来
	if _, err := fw.SaveActive(paths.StateDir, table, "rollback", snapshotID, nil, false, nil); err != nil {
		_ = fw.ClearActive(paths.StateDir)
	}
	alog(lg, audit.Entry{Actor: actor, Action: "fw.rollback", Target: table, Result: "ok",
		Detail: map[string]any{"snapshot": snapshotID, "why": why}})
	return nil
}
