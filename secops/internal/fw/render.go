package fw

import (
	"bytes"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"secops/internal/netutil"
)

// PortRule 是"按目的端口"的封禁（宿主 ingress 与容器 forward 共用）。
type PortRule struct {
	Proto string // tcp|udp
	Port  int
	Note  string
}

// PortAllow 是"该端口只允许这些源地址"的端口级白名单（FR-14）。
//
// 语义（刻意比全局 allow 更严格）：
//   - 全局 allow 集里的 IP 访问其他端口不受影响；
//   - 但访问本规则列出的端口时，只认这里的地址；
//   - 端口守卫链 priority -300 先于 allow 链 -200 执行，因此"全局白名单"无法绕过端口限制。
type PortAllow struct {
	Proto   string
	Port    int
	Prefix4 []netip.Prefix
	Prefix6 []netip.Prefix
	Note    string
}

// DockerRules 是容器端口/流量治理（FR-25）。
//
// 为什么必须单独一条 forward 链：`docker run -p 8080:80` 走 nat PREROUTING 的 DNAT，
// 报文被改写成"容器IP:容器端口"后走 forward，**永远不进 input 链**。
// 优先级取 -10 是为了早于 Docker 自己插在 filter/forward（priority 0）的 ACCEPT 生效。
type DockerRules struct {
	// Ifaces 是容器网桥名（docker0 / br-xxxx），由用户显式配置或用 secops env 查看后填入。
	Ifaces []string
	// AllowOnly 时对"入向容器流量"做白名单丢弃（出向不做，否则容器无法访问外网/DNS）。
	AllowOnly bool
	// EgressDeny 时对"容器出向"做黑名单丢弃（挡挖矿回连 C2）。
	EgressDeny bool
	// PortDenies 是需要覆盖容器发布端口的封禁（dnat 后走 forward，input 链看不到）。
	// 只对外部来源生效：同宿主容器互访（iifname=网桥）被显式 accept 豁免。
	PortDenies []PortRule
}

// Ruleset 是要渲染进 nftables 的集合内容（按来源拆分，便于按来源观察命中）。
type Ruleset struct {
	Table   string
	Allow4  []netip.Prefix
	Allow6  []netip.Prefix
	Intel4  []netip.Prefix
	Intel6  []netip.Prefix
	Manual4 []netip.Prefix
	Manual6 []netip.Prefix
	Geo4    []netip.Prefix
	Geo6    []netip.Prefix
	// AllowGeo* / AllowASN* 是白名单条目里按国家/ASN 展开的前缀。
	// 它们和 Allow4/6 一样在 -200 的 accept 链里，先于任何 drop：
	// 白名单的语义是"永不封"，优先级最高。
	AllowGeo4 []netip.Prefix
	AllowGeo6 []netip.Prefix
	AllowASN4 []netip.Prefix
	AllowASN6 []netip.Prefix
	// DenyASN* 是按 ASN 的封禁（与按国家的 geo 分开，便于看命中计数）。
	DenyASN4 []netip.Prefix
	DenyASN6 []netip.Prefix
	// AllowOnly 为 true 时链末尾追加"不在 allow 集内一律丢弃"（严格白名单模式）。
	AllowOnly bool
	// PortAllows / PortDenies 是端口维度的白名单与封禁。
	PortAllows []PortAllow
	PortDenies []PortRule
	// Docker 为 nil 表示不治理容器流量（默认）。
	Docker *DockerRules
	// DeleteFirst 为 true 时在文件开头加 delete table。
	// 只在目标表已存在时设置，并与建表放在同一个 nft -f 事务里，保证原子性。
	DeleteFirst bool
	Generated   time.Time
}

var (
	tableRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,32}$`)
	ifaceRe = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)
)

// Counts 汇总各集合条目数。
func (rs Ruleset) Counts() map[string]int {
	c := map[string]int{
		"allow4": len(rs.Allow4), "allow6": len(rs.Allow6),
		"intel4": len(rs.Intel4), "intel6": len(rs.Intel6),
		"manual4": len(rs.Manual4), "manual6": len(rs.Manual6),
		"geo4": len(rs.Geo4), "geo6": len(rs.Geo6),
		"allow_geo4": len(rs.AllowGeo4), "allow_geo6": len(rs.AllowGeo6),
		"allow_asn4": len(rs.AllowASN4), "allow_asn6": len(rs.AllowASN6),
		"deny_asn4": len(rs.DenyASN4), "deny_asn6": len(rs.DenyASN6),
		"port_allow": len(rs.PortAllows), "port_deny": len(rs.PortDenies),
	}
	if rs.Docker != nil {
		c["docker_ifaces"] = len(rs.Docker.Ifaces)
		c["port_deny_forward"] = len(rs.Docker.PortDenies)
	} else {
		c["docker_ifaces"] = 0
		c["port_deny_forward"] = 0
	}
	return c
}

func validProto(p string) bool { return p == "tcp" || p == "udp" }

func (rs Ruleset) validate() error {
	if !tableRe.MatchString(rs.Table) {
		return fmt.Errorf("非法表名 %q", rs.Table)
	}
	v4 := map[string][]netip.Prefix{"allow4": rs.Allow4, "intel4": rs.Intel4, "manual4": rs.Manual4, "geo4": rs.Geo4,
		"allow_geo4": rs.AllowGeo4, "allow_asn4": rs.AllowASN4, "deny_asn4": rs.DenyASN4}
	for name, ps := range v4 {
		for _, p := range ps {
			if !p.Addr().Is4() {
				return fmt.Errorf("%s 中混入非 IPv4 前缀 %s", name, p)
			}
		}
	}
	v6 := map[string][]netip.Prefix{"allow6": rs.Allow6, "intel6": rs.Intel6, "manual6": rs.Manual6, "geo6": rs.Geo6,
		"allow_geo6": rs.AllowGeo6, "allow_asn6": rs.AllowASN6, "deny_asn6": rs.DenyASN6}
	for name, ps := range v6 {
		for _, p := range ps {
			if p.Addr().Is4() {
				return fmt.Errorf("%s 中混入非 IPv6 前缀 %s", name, p)
			}
		}
	}

	seen := map[string]string{}
	for _, pa := range rs.PortAllows {
		if !validProto(pa.Proto) {
			return fmt.Errorf("端口白名单 proto 必须是 tcp|udp: %q", pa.Proto)
		}
		if pa.Port < 1 || pa.Port > 65535 {
			return fmt.Errorf("端口白名单端口越界: %d", pa.Port)
		}
		key := fmt.Sprintf("%s/%d", pa.Proto, pa.Port)
		if other, dup := seen[key]; dup {
			return fmt.Errorf("端口 %s 被重复声明（%s 与端口白名单冲突），拒绝渲染", key, other)
		}
		seen[key] = "port_allow"
		for _, p := range pa.Prefix4 {
			if !p.Addr().Is4() {
				return fmt.Errorf("端口 %d 白名单混入非 IPv4 前缀 %s", pa.Port, p)
			}
		}
		for _, p := range pa.Prefix6 {
			if p.Addr().Is4() {
				return fmt.Errorf("端口 %d 白名单混入非 IPv6 前缀 %s", pa.Port, p)
			}
		}
		if len(pa.Prefix4) == 0 && len(pa.Prefix6) == 0 {
			return fmt.Errorf("端口 %d 白名单为空：等价于该端口对所有人关闭，请显式写出源地址或删除该规则", pa.Port)
		}
	}
	for _, pd := range rs.PortDenies {
		if !validProto(pd.Proto) {
			return fmt.Errorf("端口封禁 proto 必须是 tcp|udp: %q", pd.Proto)
		}
		if pd.Port < 1 || pd.Port > 65535 {
			return fmt.Errorf("端口封禁端口越界: %d", pd.Port)
		}
		key := fmt.Sprintf("%s/%d", pd.Proto, pd.Port)
		if other, dup := seen[key]; dup {
			return fmt.Errorf("端口 %s 同时出现在 %s 与 port_deny，语义矛盾，拒绝渲染", key, other)
		}
		seen[key] = "port_deny"
	}
	if rs.Docker != nil {
		if len(rs.Docker.Ifaces) == 0 {
			return fmt.Errorf("docker.ifaces 为空：请先执行 secops env 查看容器网桥名（通常是 docker0），或关闭 docker.enabled")
		}
		for _, i := range rs.Docker.Ifaces {
			if !ifaceRe.MatchString(i) {
				return fmt.Errorf("非法网桥名 %q（只允许字母数字 _ . - :）", i)
			}
		}
		for _, pd := range rs.Docker.PortDenies {
			if !validProto(pd.Proto) {
				return fmt.Errorf("容器转发端口封禁 proto 必须是 tcp|udp: %q", pd.Proto)
			}
			if pd.Port < 1 || pd.Port > 65535 {
				return fmt.Errorf("容器转发端口封禁端口越界: %d", pd.Port)
			}
		}
	}
	return nil
}

func set(name, typ string, ps []netip.Prefix) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  set %s {\n    type %s\n    flags interval\n    auto-merge\n", name, typ)
	if len(ps) > 0 {
		fmt.Fprintf(&b, "    elements = {\n    %s\n    }\n", netutil.Elements(ps))
	}
	b.WriteString("  }\n")
	return b.String()
}

func ifaceSet(ifaces []string) string {
	parts := make([]string, 0, len(ifaces))
	for _, i := range ifaces {
		parts = append(parts, `"`+i+`"`)
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// Render 生成完整的 nftables 规则文本（单文件、单事务）。
func Render(rs Ruleset) (string, error) {
	if err := rs.validate(); err != nil {
		return "", err
	}
	gen := rs.Generated
	if gen.IsZero() {
		gen = time.Now().UTC()
	}
	// 输出顺序稳定：按端口、协议排序，便于 diff 与评审
	sort.Slice(rs.PortAllows, func(i, j int) bool {
		if rs.PortAllows[i].Port != rs.PortAllows[j].Port {
			return rs.PortAllows[i].Port < rs.PortAllows[j].Port
		}
		return rs.PortAllows[i].Proto < rs.PortAllows[j].Proto
	})
	sort.Slice(rs.PortDenies, func(i, j int) bool {
		if rs.PortDenies[i].Port != rs.PortDenies[j].Port {
			return rs.PortDenies[i].Port < rs.PortDenies[j].Port
		}
		return rs.PortDenies[i].Proto < rs.PortDenies[j].Proto
	})

	var b bytes.Buffer
	b.WriteString("#!/usr/sbin/nft -f\n")
	fmt.Fprintf(&b, "# generated by secops at %s\n", gen.Format(time.RFC3339))
	b.WriteString("# 本表由 secops 独占管理。链优先级：端口守卫 -300 → 白名单 -200 → 封禁 -100 → 容器 forward -10。\n")
	if rs.DeleteFirst {
		fmt.Fprintf(&b, "delete table inet %s\n", rs.Table)
	}
	fmt.Fprintf(&b, "table inet %s {\n", rs.Table)
	b.WriteString(set("allow4", "ipv4_addr", rs.Allow4))
	b.WriteString(set("allow6", "ipv6_addr", rs.Allow6))
	b.WriteString(set("intel4", "ipv4_addr", rs.Intel4))
	b.WriteString(set("intel6", "ipv6_addr", rs.Intel6))
	b.WriteString(set("manual4", "ipv4_addr", rs.Manual4))
	b.WriteString(set("manual6", "ipv6_addr", rs.Manual6))
	b.WriteString(set("geo4", "ipv4_addr", rs.Geo4))
	b.WriteString(set("geo6", "ipv6_addr", rs.Geo6))
	b.WriteString(set("allow_geo4", "ipv4_addr", rs.AllowGeo4))
	b.WriteString(set("allow_geo6", "ipv6_addr", rs.AllowGeo6))
	b.WriteString(set("allow_asn4", "ipv4_addr", rs.AllowASN4))
	b.WriteString(set("allow_asn6", "ipv6_addr", rs.AllowASN6))
	b.WriteString(set("deny_asn4", "ipv4_addr", rs.DenyASN4))
	b.WriteString(set("deny_asn6", "ipv6_addr", rs.DenyASN6))
	for _, pa := range rs.PortAllows {
		if len(pa.Prefix4) > 0 {
			b.WriteString(set(fmt.Sprintf("ap_%d_%s4", pa.Port, pa.Proto), "ipv4_addr", pa.Prefix4))
		}
		if len(pa.Prefix6) > 0 {
			b.WriteString(set(fmt.Sprintf("ap_%d_%s6", pa.Port, pa.Proto), "ipv6_addr", pa.Prefix6))
		}
	}

	// --- 端口守卫：priority -300，先于白名单链执行 ---
	if len(rs.PortAllows) > 0 || len(rs.PortDenies) > 0 {
		b.WriteString("\n  chain ingress_port_guard {\n    type filter hook input priority -300; policy accept;\n")
		b.WriteString("    iif lo accept\n")
		// 必须先放已建立连接：否则一次 apply 会把正在跑的 SSH/长连接切断
		b.WriteString("    ct state established,related accept\n")
		for _, pa := range rs.PortAllows {
			cmt := ""
			if pa.Note != "" {
				cmt = " comment \"只允许白名单来源\""
			}
			if len(pa.Prefix4) > 0 {
				fmt.Fprintf(&b, "    ip  saddr != @ap_%d_%s4 %s dport %d counter drop%s\n",
					pa.Port, pa.Proto, pa.Proto, pa.Port, cmt)
			}
			if len(pa.Prefix6) > 0 {
				fmt.Fprintf(&b, "    ip6 saddr != @ap_%d_%s6 %s dport %d counter drop%s\n",
					pa.Port, pa.Proto, pa.Proto, pa.Port, cmt)
			}
		}
		for _, pd := range rs.PortDenies {
			cmt := ""
			if pd.Note != "" {
				cmt = ` comment "` + pd.Note + `"`
			}
			fmt.Fprintf(&b, "    %s dport %d counter drop%s\n", pd.Proto, pd.Port, cmt)
		}
		b.WriteString("  }\n")
	}

	b.WriteString("\n  chain ingress_allow {\n    type filter hook input priority -200; policy accept;\n    iif lo accept\n")
	b.WriteString("    ct state established,related accept\n")
	b.WriteString("    ip  saddr @allow4 accept\n")
	b.WriteString("    ip6 saddr @allow6 accept\n")
	b.WriteString("    # 白名单条目里按国家/ASN 展开的部分：同样在 drop 之前 accept（白名单=永不封）\n")
	b.WriteString("    ip  saddr @allow_geo4 counter accept\n")
	b.WriteString("    ip6 saddr @allow_geo6 counter accept\n")
	b.WriteString("    ip  saddr @allow_asn4 counter accept\n")
	b.WriteString("    ip6 saddr @allow_asn6 counter accept\n  }\n")
	b.WriteString("\n  chain ingress_deny {\n    type filter hook input priority -100; policy accept;\n")
	b.WriteString("    ip  saddr @intel4  counter drop\n")
	b.WriteString("    ip6 saddr @intel6  counter drop\n")
	b.WriteString("    ip  saddr @manual4 counter drop\n")
	b.WriteString("    ip6 saddr @manual6 counter drop\n")
	b.WriteString("    ip  saddr @geo4    counter drop\n")
	b.WriteString("    ip6 saddr @geo6    counter drop\n")
	b.WriteString("    ip  saddr @deny_asn4 counter drop\n")
	b.WriteString("    ip6 saddr @deny_asn6 counter drop\n")
	if rs.AllowOnly {
		b.WriteString("    # allow_only 模式：白名单之外一律丢弃（含按国家/ASN 的白名单条目）\n")
		b.WriteString("    ip  saddr != @allow4 ip  saddr != @allow_geo4 ip  saddr != @allow_asn4 counter drop\n")
		b.WriteString("    ip6 saddr != @allow6 ip6 saddr != @allow_geo6 ip6 saddr != @allow_asn6 counter drop\n")
	}
	b.WriteString("  }\n")

	// --- 容器治理：priority -10，早于 Docker 自己的 priority 0 规则 ---
	if rs.Docker != nil {
		ifs := ifaceSet(rs.Docker.Ifaces)
		b.WriteString("\n  # 容器入向：DNAT 后走 forward，input 链看不到，必须单独一条链\n")
		b.WriteString("  chain fwd_in {\n    type filter hook forward priority -10; policy accept;\n")
		b.WriteString("    ct state established,related accept\n")
		// 白名单同样优先：accept 放在所有 drop 之前，容器转发流量也不会误封白名单来源。
		fmt.Fprintf(&b, "    oifname %s ip  saddr @allow_geo4 counter accept\n", ifs)
		fmt.Fprintf(&b, "    oifname %s ip6 saddr @allow_geo6 counter accept\n", ifs)
		fmt.Fprintf(&b, "    oifname %s ip  saddr @allow_asn4 counter accept\n", ifs)
		fmt.Fprintf(&b, "    oifname %s ip6 saddr @allow_asn6 counter accept\n", ifs)
		fmt.Fprintf(&b, "    oifname %s ip  saddr @intel4  counter drop\n", ifs)
		fmt.Fprintf(&b, "    oifname %s ip6 saddr @intel6  counter drop\n", ifs)
		fmt.Fprintf(&b, "    oifname %s ip  saddr @manual4 counter drop\n", ifs)
		fmt.Fprintf(&b, "    oifname %s ip6 saddr @manual6 counter drop\n", ifs)
		fmt.Fprintf(&b, "    oifname %s ip  saddr @geo4    counter drop\n", ifs)
		fmt.Fprintf(&b, "    oifname %s ip6 saddr @geo6    counter drop\n", ifs)
		fmt.Fprintf(&b, "    oifname %s ip  saddr @deny_asn4 counter drop\n", ifs)
		fmt.Fprintf(&b, "    oifname %s ip6 saddr @deny_asn6 counter drop\n", ifs)
		if rs.Docker.AllowOnly {
			b.WriteString("    # 严格白名单只作用于入向，出向仍放行（否则容器断网断 DNS）\n")
			fmt.Fprintf(&b, "    oifname %s ip  saddr != @allow4 ip  saddr != @allow_geo4 ip  saddr != @allow_asn4 counter drop\n", ifs)
			fmt.Fprintf(&b, "    oifname %s ip6 saddr != @allow6 ip6 saddr != @allow_geo6 ip6 saddr != @allow_asn6 counter drop\n", ifs)
		}
		if len(rs.Docker.PortDenies) > 0 {
			// 显式豁免同宿主容器互访/网桥来源：直接 accept，而不是指望"规则碰巧不匹配"。
			// 位置在 intel/manual/geo 之后：容器之间的横向流量仍然受情报黑名单约束。
			b.WriteString("    # 容器互访/网桥来源显式豁免（保住同宿主业务；外部来源经 DNAT 后仍按端口丢弃）\n")
			fmt.Fprintf(&b, "    iifname %s accept\n", ifs)
			for _, pd := range rs.Docker.PortDenies {
				cmt := ""
				if pd.Note != "" {
					cmt = ` comment "` + pd.Note + `"`
				}
				fmt.Fprintf(&b, "    oifname %s %s dport %d counter drop%s\n", ifs, pd.Proto, pd.Port, cmt)
			}
		}
		b.WriteString("  }\n")
		if rs.Docker.EgressDeny {
			b.WriteString("\n  # 容器出向：只封黑名单（挡挖矿回连 C2；误报代价=容器访问该对端失败）\n")
			b.WriteString("  chain fwd_out {\n    type filter hook forward priority -10; policy accept;\n")
			fmt.Fprintf(&b, "    iifname %s ip  daddr @allow_geo4 counter accept\n", ifs)
			fmt.Fprintf(&b, "    iifname %s ip6 daddr @allow_geo6 counter accept\n", ifs)
			fmt.Fprintf(&b, "    iifname %s ip  daddr @allow_asn4 counter accept\n", ifs)
			fmt.Fprintf(&b, "    iifname %s ip6 daddr @allow_asn6 counter accept\n", ifs)
			fmt.Fprintf(&b, "    iifname %s ip  daddr @intel4  counter drop\n", ifs)
			fmt.Fprintf(&b, "    iifname %s ip6 daddr @intel6  counter drop\n", ifs)
			fmt.Fprintf(&b, "    iifname %s ip  daddr @manual4 counter drop\n", ifs)
			fmt.Fprintf(&b, "    iifname %s ip6 daddr @manual6 counter drop\n", ifs)
			fmt.Fprintf(&b, "    iifname %s ip  daddr @geo4    counter drop\n", ifs)
			fmt.Fprintf(&b, "    iifname %s ip6 daddr @geo6    counter drop\n", ifs)
			fmt.Fprintf(&b, "    iifname %s ip  daddr @deny_asn4 counter drop\n", ifs)
			fmt.Fprintf(&b, "    iifname %s ip6 daddr @deny_asn6 counter drop\n", ifs)
			b.WriteString("  }\n")
		}
	}
	b.WriteString("}\n")
	return b.String(), nil
}
