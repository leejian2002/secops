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
)

// Backend 描述本机的防火墙现状。
type Backend struct {
	Kind      string `json:"kind"`    // nft | ipset | ""（都没有）
	Manager   string `json:"manager"` // none | ufw | firewalld | nftables | iptables
	NftBin    string `json:"nft_bin,omitempty"`
	IPSetBin  string `json:"ipset_bin,omitempty"`
	UFWActive bool   `json:"ufw_active"`
	Firewalld bool   `json:"firewalld_active"`
	// IPTablesKind 区分 iptables-legacy 与 iptables-nft（两者规则不在同一处），
	// 空表示没装 iptables。fail2ban 排查"封了没生效"经常就是看错了表。
	IPTablesKind string   `json:"iptables_kind,omitempty"`
	Notes        []string `json:"notes,omitempty"`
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
	return fmt.Sprintf("backend=%s manager=%s nft=%q ipset=%q ufw=%v firewalld=%v",
		b.Kind, b.Manager, b.NftBin, b.IPSetBin, b.UFWActive, b.Firewalld)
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
	b.UFWActive = serviceActive("ufw")
	b.Firewalld = serviceActive("firewalld")
	switch {
	case b.Firewalld:
		b.Manager = "firewalld"
	case b.UFWActive:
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
	if b.UFWActive {
		b.Notes = append(b.Notes, "检测到 ufw active：本工具不碰 ufw 的表，只建自己的表（优先级更高）")
	}
	if b.Firewalld {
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
