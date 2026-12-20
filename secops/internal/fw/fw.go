// Package fw 负责防火墙后端探测、nftables 规则渲染、应用、快照与回滚。
//
// 核心设计决策（与方案文档 §5.4 一致）：
//  1. 只做加法：建自己的独立表，永不 flush 别人的表、永不改默认策略。
//  2. 白名单优先：allow 链用更低的优先级（-200）先于 deny 链（-100）执行。
//  3. 失败开放：应用失败时保留上一版生效集合；本工具不制造"全阻断"。
//  4. 一切可回滚：应用前 dump 现有表，回滚 = 恢复 dump。
package fw

import (
	"bytes"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"secops/internal/distro"
)

// FirewallState 是本机某个防火墙的三态：未安装 / 已安装未运行 / 运行中。
//
// 管理台不再把"没装"和"装了没开"糊成"未启用"——这两种情况的处理动作完全不同
// （前者要装，后者要 start/enable）。
type FirewallState struct {
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	State     string `json:"state"` // missing | stopped | running
}

// firewallState 归一三态。
func firewallState(installed, running bool) FirewallState {
	switch {
	case !installed:
		return FirewallState{State: "missing"}
	case running:
		return FirewallState{Installed: true, Running: true, State: "running"}
	default:
		return FirewallState{Installed: true, State: "stopped"}
	}
}

// Backend 描述本机的防火墙现状。
type Backend struct {
	Kind     string `json:"kind"`    // nft | ipset | ""（都没有）
	Manager  string `json:"manager"` // none | ufw | firewalld | nftables | iptables
	NftBin   string `json:"nft_bin,omitempty"`
	IPSetBin string `json:"ipset_bin,omitempty"`
	// 发行版信息：前端按家族决定展示 ufw 还是 firewalld。
	DistroID   string `json:"distro_id,omitempty"`
	DistroName string `json:"distro_name,omitempty"`
	Family     string `json:"family,omitempty"` // debian|rhel|fedora|suse|arch|alpine
	// 各防火墙的真实三态。
	UFW       FirewallState `json:"ufw"`
	Firewalld FirewallState `json:"firewalld"`
	// Primary 是本发行版家族对应、管理台应展示的那一个（ufw/firewalld）。
	// 家族不认识时按"在跑的 > 已安装的"退化成其中一个，空表示两个都没装。
	Primary string `json:"primary,omitempty"`
	// FirewallConflict 非本家族默认的防火墙也在运行时的提示：不静默隐藏真实冲突。
	FirewallConflict string `json:"firewall_conflict,omitempty"`
	// IPTablesKind 区分 iptables-legacy 与 iptables-nft（两者规则不在同一处），
	// 空表示没装 iptables。fail2ban 排查"封了没生效"经常就是看错了表。
	IPTablesKind string   `json:"iptables_kind,omitempty"`
	Notes        []string `json:"notes,omitempty"`
}

// planFirewallDisplay 决定管理台展示哪个防火墙，以及是否要提示"另一个也在跑"。
//
// 规则：debian 系 → ufw；rhel/fedora/suse 系 → firewalld；其它家族按"在跑的优先，
// 其次已安装的"退化成一项；两个都没装则不展示。
func planFirewallDisplay(family string, ufw, firewalld FirewallState) (primary, conflict string) {
	switch family {
	case "debian":
		primary = "ufw"
	case "rhel", "fedora", "suse":
		primary = "firewalld"
	default:
		switch {
		case firewalld.Running:
			primary = "firewalld"
		case ufw.Running:
			primary = "ufw"
		case firewalld.Installed:
			primary = "firewalld"
		case ufw.Installed:
			primary = "ufw"
		}
	}
	switch {
	case primary == "ufw" && firewalld.Running:
		conflict = "检测到 firewalld 也在运行：与本发行版默认的 ufw 并存，两套规则可能互相覆盖"
	case primary == "firewalld" && ufw.Running:
		conflict = "检测到 ufw 也在运行：与本发行版默认的 firewalld 并存，两套规则可能互相覆盖"
	}
	return primary, conflict
}

// iptablesKind 读 `iptables --version` 判断后端：legacy | nft | unknown。
func iptablesKind() string {
	out, err := exec.Command("iptables", "--version").CombinedOutput()
	if err != nil {
		return ""
	}
	s := strings.ToLower(string(out))
	switch {
	case strings.Contains(s, "nf_tables"):
		return "nft"
	case strings.Contains(s, "legacy"):
		return "legacy"
	}
	return "unknown"
}

func (b Backend) String() string {
	return fmt.Sprintf("backend=%s manager=%s nft=%q ipset=%q family=%s ufw=%s firewalld=%s",
		b.Kind, b.Manager, b.NftBin, b.IPSetBin, b.Family, b.UFW.State, b.Firewalld.State)
}

func look(name string) string {
	p, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	return p
}

func serviceActive(name string) bool {
	out, err := exec.Command("systemctl", "is-active", name).Output()
	if err != nil && len(out) == 0 {
		return false
	}
	return strings.TrimSpace(string(out)) == "active"
}

// Probe 探测本机可用的后端与管理器。不安装任何东西、不改任何状态。
func Probe() Backend {
	b := Backend{NftBin: look("nft"), IPSetBin: look("ipset")}
	if di, err := distro.Detect(); err == nil {
		b.DistroID, b.DistroName, b.Family = di.ID, di.Name, di.Family
	}
	b.UFW = firewallState(look("ufw") != "", serviceActive("ufw"))
	b.Firewalld = firewallState(look("firewall-cmd") != "", serviceActive("firewalld"))
	b.Primary, b.FirewallConflict = planFirewallDisplay(b.Family, b.UFW, b.Firewalld)
	switch {
	case b.Firewalld.Running:
		b.Manager = "firewalld"
	case b.UFW.Running:
		b.Manager = "ufw"
	case b.NftBin != "":
		b.Manager = "nftables"
	case look("iptables") != "":
		b.Manager = "iptables"
	default:
		b.Manager = "none"
	}
	if b.NftBin != "" {
		b.Kind = "nft"
	} else if b.IPSetBin != "" {
		b.Kind = "ipset"
	} else {
		b.Notes = append(b.Notes, "未找到 nft 或 ipset；需要安装 nftables/ipset 才能启用网络侧防护")
	}
	if b.UFW.Running {
		b.Notes = append(b.Notes, "检测到 ufw active：本工具不碰 ufw 的表，只建自己的表（优先级更高）")
	}
	if b.Firewalld.Running {
		b.Notes = append(b.Notes, "检测到 firewalld：优先走 firewall-cmd 的 ipset/zone=drop 接口，避免抢管规则")
	}
	if look("iptables") != "" {
		b.IPTablesKind = iptablesKind()
		if b.IPTablesKind == "legacy" {
			b.Notes = append(b.Notes, "iptables 是 legacy 后端（iptables-legacy）：fail2ban 用 nftables-multiport 时规则落在 nft 表 f2b-* 里，与 `iptables -L -n` 看到的不是同一份，排查要同时看 `nft list ruleset`")
			if b.NftBin == "" {
				b.Notes = append(b.Notes, "legacy iptables 且未找到 nft：nftables-multiport 会直接失效，请改用 iptables-multiport 或先装 nftables")
			}
		}
	}
	return b
}

// Exec 统一执行入口（参数数组，绝不经过 shell，避免命令注入）。
func Exec(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	s := out.String()
	if err != nil {
		return s, fmt.Errorf("%s %s 失败: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(s))
	}
	return s, nil
}

// TableExists 判断目标表是否已存在（决定渲染时是否要 DeleteFirst）。
func TableExists(table string) bool {
	out, err := Exec("nft", "list", "table", "inet", table)
	return err == nil && strings.Contains(out, "table inet "+table)
}

// listTable 读取表当前内容，同时返回表是否存在。
// 合并"判断存在"与"取回规则"两步，避免 Apply 里为这两目的各执行一次 nft。
func listTable(table string) (string, bool) {
	out, err := Exec("nft", "list", "table", "inet", table)
	if err != nil {
		return "", false
	}
	return out, strings.Contains(out, "table inet "+table)
}

// Counter 读取某条规则的命中计数（用于"规则到底有没有生效"的可观测性）。
type Counter struct {
	Set     string `json:"set"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

// ReadCounters 解析 nft 输出里的 counter（形如 ip saddr @intel4 counter packets 12 bytes 720 drop）。
func ReadCounters(table string) ([]Counter, error) {
	out, err := Exec("nft", "list", "table", "inet", table)
	if err != nil {
		return nil, err
	}
	var cs []Counter
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "counter") || !strings.Contains(line, "drop") {
			continue
		}
		fields := strings.Fields(line)
		var c Counter
		for i := 0; i+1 < len(fields); i++ {
			switch fields[i] {
			case "packets":
				c.Packets, _ = strconv.ParseInt(fields[i+1], 10, 64)
			case "bytes":
				c.Bytes, _ = strconv.ParseInt(fields[i+1], 10, 64)
			}
		}
		for _, f := range fields {
			if strings.HasPrefix(f, "@") {
				c.Set = strings.TrimPrefix(f, "@")
				break
			}
		}
		cs = append(cs, c)
	}
	return cs, nil
}
