// Package hostinfo 回答两个运维问题：谁在连我，我在哪家云上。
//
// 用途：把"当前真实的管理入口 IP"变成可复制的白名单候选，避免拍脑袋把某个 IP 写进 allow。
// 只读 /proc、DMI 与少量本机命令，不发任何网络请求。
package hostinfo

import (
	"bufio"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Peer 是一条已建立的 SSH 入向连接（远端即运维来源）。
type Peer struct {
	IP     string `json:"ip"`
	Count  int    `json:"count"`
	Source string `json:"source"` // proc|env
}

// dmiVendorPaths 依序尝试；不同发行版/内核暴露的字段略有差异。
var dmiVendorPaths = []string{
	"/sys/class/dmi/id/sys_vendor",
	"/sys/class/dmi/id/product_name",
	"/sys/class/dmi/id/board_vendor",
}

// Vendor 给出宿主虚拟化/云厂商的粗略判断（只用于给出"去哪找控制台"的提示，不作为鉴权依据）。
func Vendor(root string) string {
	var parts []string
	for _, p := range dmiVendorPaths {
		b, err := os.ReadFile(root + p)
		if err != nil {
			continue
		}
		v := strings.TrimSpace(string(b))
		if v != "" {
			parts = append(parts, v)
		}
	}
	joined := strings.Join(parts, " ")
	low := strings.ToLower(joined)
	switch {
	case strings.Contains(low, "alibaba") || strings.Contains(low, "aliyun"):
		return "aliyun"
	case strings.Contains(low, "tencent"):
		return "tencent"
	case strings.Contains(low, "huawei") || strings.Contains(low, "openstack"):
		return "huawei"
	case strings.Contains(low, "amazon") || strings.Contains(low, "ec2"):
		return "aws"
	case strings.Contains(low, "vmware"):
		return "vmware"
	case strings.Contains(low, "kvm") || strings.Contains(low, "qemu"):
		return "kvm"
	case strings.Contains(low, "microsoft") || strings.Contains(low, "hyper-v"):
		return "hyperv"
	}
	if joined == "" {
		return "unknown"
	}
	return "other:" + joined
}

// ConsoleHint 说明该厂商的"带外/控制台"入口特性。关键结论：控制台走厂商自己的管理网，
// 不经过 guest 防火墙，所以**不要**试图把控制台 IP 加进 allow —— 加不进去也不必加。
func ConsoleHint(vendor string) string {
	switch vendor {
	case "aliyun":
		return "阿里云：ECS 控制台 → 远程连接（VNC/Workbench）走云内部管理通道，不受本机 nft 规则影响；Workbench 走公网但源 IP 不固定且未公布，不要依赖白名单"
	case "tencent":
		return "腾讯云：CVM 控制台 → VNC 登录走云内部管理通道，不受本机防火墙影响；OrcaTerm 走公网、源 IP 不固定"
	case "huawei":
		return "华为云：ECS 控制台 → VNC 登录走管理通道，不受本机规则影响"
	case "aws":
		return "AWS：EC2 Instance Connect 走公网（源段公布但会变，且依赖实例 agent）；Session Manager 走 SSM Agent 出站长连接，天然不需要入站放行，是免防火墙锁死的最佳通道"
	case "vmware":
		return "VMware：vCenter/ESXi 控制台（Web Console）走宿主管理网，不经过 guest 防火墙"
	case "kvm", "hyperv":
		return "KVM/Hyper-V：宿主机 virsh console / Hyper-V 控制台直连串口或虚拟控制台，不经过 guest 网络栈"
	}
	return "未识别虚拟化平台：请确认是否存在带外管理（IPMI/iDRAC/iLO/串口控制台），它不经过本机网络栈"
}

// PeersFromProc 解析 /proc/net/tcp 与 tcp6 的内容，返回"连到本机 22 端口且已建立"的远端 IP。
//
// 纯函数，便于用固定样本做单测（/proc 的十六进制小端格式很容易解析错）。
func PeersFromProc(tcp4, tcp6, sshEnv string) []Peer {
	counts := map[string]int{}
	parse := func(content string) {
		sc := bufio.NewScanner(strings.NewReader(content))
		first := true
		for sc.Scan() {
			if first {
				first = false // 跳过表头
				continue
			}
			f := strings.Fields(sc.Text())
			if len(f) < 4 {
				continue
			}
			local := f[1]
			remote := f[2]
			state := f[3]
			if state != "01" { // 只要 ESTABLISHED
				continue
			}
			lport := hexPort(local)
			if lport != 22 {
				continue
			}
			if ip := hexIP(remote); ip != "" {
				counts[ip]++
			}
		}
	}
	if tcp4 != "" {
		parse(tcp4)
	}
	if tcp6 != "" {
		parse(tcp6)
	}
	// SSH_CONNECTION="<client ip> <client port> <server ip> <server port>"
	if sshEnv != "" {
		if f := strings.Fields(sshEnv); len(f) >= 1 && net.ParseIP(f[0]) != nil {
			counts[f[0]]++
		}
	}
	var out []Peer
	for ip, n := range counts {
		src := "proc"
		if sshEnv != "" && strings.HasPrefix(sshEnv, ip+" ") {
			src = "env"
		}
		out = append(out, Peer{IP: ip, Count: n, Source: src})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// hexPort 取地址字段 ":0016" 里的端口（十六进制）。
func hexPort(addr string) int {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return 0
	}
	p, err := strconv.ParseInt(addr[i+1:], 16, 32)
	if err != nil {
		return 0
	}
	return int(p)
}

// hexIP 把 /proc 的地址字段还原成点分/冒号形式。
//
// IPv4："0100007F" 是一个 32 位小端字（字节序为 7F 00 00 01）→ 127.0.0.1；
// 10.0.0.5 写作 "0500000A"。
// IPv6：32 个 hex 分 4 组，每组 8 hex 同样是一个 32 位小端字。
func hexIP(addr string) string {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return ""
	}
	h := addr[:i]
	switch len(h) {
	case 8:
		var b [4]byte
		for k := 0; k < 4; k++ {
			v, err := strconv.ParseUint(h[k*2:k*2+2], 16, 8)
			if err != nil {
				return ""
			}
			b[3-k] = byte(v) // 整字小端：字符串里第一个字节是 IP 的最后一个字节
		}
		return net.IP(b[:]).String()
	case 32:
		var b [16]byte
		for g := 0; g < 4; g++ {
			grp := h[g*8 : g*8+8]
			for k := 0; k < 4; k++ {
				v, err := strconv.ParseUint(grp[k*2:k*2+2], 16, 8)
				if err != nil {
					return ""
				}
				b[g*4+(3-k)] = byte(v)
			}
		}
		return net.IP(b[:]).String()
	}
	return ""
}

// SSHPeers 读取本机 /proc 与 SSH_CONNECTION，返回当前运维来源。
func SSHPeers() []Peer {
	var b4, b6 string
	if f, err := os.ReadFile("/proc/net/tcp"); err == nil {
		b4 = string(f)
	}
	if f, err := os.ReadFile("/proc/net/tcp6"); err == nil {
		b6 = string(f)
	}
	return PeersFromProc(b4, b6, os.Getenv("SSH_CONNECTION"))
}

// Suggestions 生成"应该写进 guard.rescue_ips / allow 的候选"，并明确标出不可靠来源。
type Suggestions struct {
	Vendor      string   `json:"vendor"`
	ConsoleHint string   `json:"console_hint"`
	SSHPeers    []string `json:"ssh_peers,omitempty"`
	RescueIPs   []string `json:"rescue_ips,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
}

func BuildSuggestions(rescue []string, vendor string, peers []Peer) Suggestions {
	s := Suggestions{Vendor: vendor, ConsoleHint: ConsoleHint(vendor), RescueIPs: rescue}
	for _, p := range peers {
		s.SSHPeers = append(s.SSHPeers, p.IP)
	}
	if len(s.SSHPeers) == 0 {
		s.Warnings = append(s.Warnings, "未发现已建立的 SSH 连接：请在**正在 SSH 的会话里**执行，否则拿不到真实来源 IP")
	}
	for _, ip := range s.SSHPeers {
		if strings.HasPrefix(ip, "100.64.") {
			s.Warnings = append(s.Warnings, ip+" 属于运营商级 NAT（CGNAT）段：加白名单大概率无法复现同一地址，不要依赖它")
		}
	}
	if len(rescue) == 0 {
		s.Warnings = append(s.Warnings, "guard.rescue_ips 为空：allow_only 一旦把运维 IP 判错，只剩带外控制台能进")
	}
	return s
}
