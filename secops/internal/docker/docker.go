// Package docker 只做"发现"，不做任何配置变更。
//
// 用途：Docker 把宿主机端口借给了容器，`-p 8080:80` 的报文经 nat PREROUTING DNAT 后
// 走 forward 链，宿主 input 链（secops 现有两条链）完全看不到 —— 用户很容易以为
// 端口已受保护。这里把真实暴露面列出来，供 secops env / 管理台提示。
//
// 依赖 docker CLI 而非 Docker socket：不需要额外权限模型，非 root 用户无 socket 权限时
// 自然降级为 Present=false + 警告，不会让整个诊断报错。
package docker

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Port 是一个已发布端口映射。
type Port struct {
	Container string
	HostIP    string
	HostPort  int
	InnerPort int
	Proto     string
	// Public 表示宿主侧监听地址是 0.0.0.0 / [::] / 空（即对所有来源开放），
	// 这类映射不受 secops input 链管辖，需要在管理台标红提示。
	Public bool
}

// Info 是一次环境探测结果。
type Info struct {
	Installed bool     `json:"installed"`
	Reachable bool     `json:"reachable"` // docker info 成功（socket 可访问）
	Version   string   `json:"version,omitempty"`
	Ifaces    []string `json:"ifaces,omitempty"` // 发现的 docker 网桥
	CNIIfaces []string `json:"cni_ifaces,omitempty"`
	Published []Port   `json:"published,omitempty"`
	// HostNetwork 是 --network host 的容器名：它们的端口直接监听在宿主上，
	// 走 input 链而不是 forward 链，docker 段对它们不起作用。
	HostNetwork []string `json:"host_network,omitempty"`
	Containers  int      `json:"containers"`
	Warnings    []string `json:"warnings,omitempty"`
}

// HostNetworkMarker 是 docker ps 里 host 网络的 Networks 字段值。
const HostNetworkMarker = "host"

// Running 表示 docker 可用且能查到容器。
func (i Info) Running() bool { return i.Installed && i.Reachable }

// PublicPorts 返回"对外暴露且不由 secops input 链管辖"的端口。
func (i Info) PublicPorts() []Port {
	var out []Port
	for _, p := range i.Published {
		if p.Public {
			out = append(out, p)
		}
	}
	return out
}

var (
	// 分离宿主地址与端口段：0.0.0.0:8080->80/tcp、[::]:8080->80/tcp、8080->80/tcp
	bracketRe = regexp.MustCompile(`^\[([0-9a-fA-F:]*)\]:`)
	ipv4Host  = regexp.MustCompile(`^([0-9.]+):`)
	// 端口段：8080->80/tcp、8000-8002->8000-8002/tcp
	portSpecRe = regexp.MustCompile(`^(\d+)(?:-(\d+))?->(\d+)(?:-(\d+))?/(tcp|udp)$`)
)

// maxRange 限制端口区间展开条数，避免 -p 1-65535 之类把状态页撑爆。
const maxRange = 512

// ParsePortMap 解析 `docker ps --format '{{.Names}}\t{{.Ports}}'` 的一行。
//
// 返回值按宿主端口升序；无法识别的片段忽略（例如未发布端口时 docker 显示空串，
// 或 host 模式容器根本不显示端口）。
func ParsePortMap(container, spec string) []Port {
	var out []Port
	for _, f := range strings.Split(spec, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		hostIP, rest := "", f
		if m := bracketRe.FindStringSubmatch(f); m != nil {
			hostIP, rest = m[1], f[len(m[0]):]
		} else if m := ipv4Host.FindStringSubmatch(f); m != nil {
			hostIP, rest = m[1], f[len(m[0]):]
		}
		m := portSpecRe.FindStringSubmatch(rest)
		if m == nil {
			continue
		}
		hp, _ := strconv.Atoi(m[1])
		hpEnd := hp
		if m[2] != "" {
			hpEnd, _ = strconv.Atoi(m[2])
		}
		ip, _ := strconv.Atoi(m[3])
		ipEnd := ip
		if m[4] != "" {
			ipEnd, _ = strconv.Atoi(m[4])
		}
		n := hpEnd - hp + 1
		if n <= 0 || ipEnd-ip+1 != n || n > maxRange {
			// 区间不对称（docker 也不允许）或过大：只保留首条，交给人看
			n = 1
		}
		for i := 0; i < n; i++ {
			out = append(out, Port{
				Container: container, HostIP: hostIP,
				HostPort: hp + i, InnerPort: ip + i,
				Proto: m[5], Public: isPublic(hostIP),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HostPort != out[j].HostPort {
			return out[i].HostPort < out[j].HostPort
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}

func isPublic(hostIP string) bool {
	return hostIP == "" || hostIP == "0.0.0.0" || hostIP == "::"
}

// DiscoverIfaces 从 /sys/class/net 找容器网桥：docker0 与 br-xxxx。
//
// 只读 sysfs，不调用 docker，因此即使 docker 守护进程挂了也能给出线索。
// 返回值已排序，直接可用作 policy 里的 docker.ifaces。
func DiscoverIfaces(root string) []string {
	if root == "" {
		root = "/sys/class/net"
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		name := e.Name()
		if name != "docker0" && !strings.HasPrefix(name, "br-") {
			continue
		}
		// 必须真的是网桥，否则 br- 前缀的其它虚拟设备会被误配
		if st, err := os.Stat(filepath.Join(root, name, "bridge")); err != nil || !st.IsDir() {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// DiscoverCNI 发现 k8s/CNI 与 podman 的网桥/隧道设备。
//
// 刻意与 docker 网桥分开返回：CNI 设备是否纳入规则由人决定（默认不进规则集），
// 自动把 cni0/flannel.1 塞进 allow_only 白名单会误伤集群流量。
func DiscoverCNI(root string) []string {
	if root == "" {
		root = "/sys/class/net"
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		n := e.Name()
		switch {
		case n == "cni0", n == "flannel.1", n == "vxlan.calico", n == "podman0",
			strings.HasPrefix(n, "cilium"), strings.HasPrefix(n, "cali"):
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// Detect 探测本机 Docker 状态。任何失败都降级为可解释的 Info，不返回 error。
func Detect() Info {
	info := Info{}
	if _, err := exec.LookPath("docker"); err != nil {
		return info
	}
	info.Installed = true
	info.Ifaces = DiscoverIfaces("/sys/class/net")
	info.CNIIfaces = DiscoverCNI("/sys/class/net")
	if len(info.Ifaces) == 0 && len(info.CNIIfaces) == 0 {
		info.Warnings = append(info.Warnings,
			"未发现容器网桥（docker0/br-*）：若 docker 用自定义 bridge 或 k8s/CNI，请手动确认网桥名")
	}
	if out, err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").Output(); err == nil {
		info.Reachable = true
		info.Version = strings.TrimSpace(string(out))
	} else {
		info.Warnings = append(info.Warnings,
			"docker CLI 存在但无法访问守护进程（当前用户无 socket 权限？）：容器端口信息未知，请以 root 复测")
		return info
	}
	out, err := exec.Command("docker", "ps", "--no-trunc",
		"--format", "{{.Names}}\t{{.Ports}}\t{{.Networks}}").Output()
	if err != nil {
		info.Warnings = append(info.Warnings, "docker ps 失败："+err.Error())
		return info
	}
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, rest, _ := strings.Cut(line, "\t")
		spec, nets, _ := strings.Cut(rest, "\t")
		name = strings.TrimSpace(name)
		info.Containers++
		info.Published = append(info.Published, ParsePortMap(name, spec)...)
		if isHostNetwork(nets) {
			info.HostNetwork = append(info.HostNetwork, name)
		}
	}
	if n := len(info.PublicPorts()); n > 0 {
		info.Warnings = append(info.Warnings, fmtPublicWarning(n))
	}
	if len(info.HostNetwork) > 0 {
		info.Warnings = append(info.Warnings, "有 "+strconv.Itoa(len(info.HostNetwork))+
			" 个容器使用 --network host：其端口由宿主 input 链管辖，docker 段（forward）对它们无效，需用 allow_ports/deny_ports 在 input 上治理")
	}
	return info
}

// isHostNetwork 判断 Networks 字段是否含 host（host 模式容器端口不显示在 Ports 里）。
func isHostNetwork(nets string) bool {
	for _, n := range strings.Split(nets, ",") {
		if strings.TrimSpace(n) == HostNetworkMarker {
			return true
		}
	}
	return false
}

func fmtPublicWarning(n int) string {
	return "有 " + strconv.Itoa(n) + " 个容器端口绑定在 0.0.0.0/[::]：这些端口由 Docker 自己的 DNAT 直接放行，secops 的 input 链管不到；" +
		"要么改成 127.0.0.1:宿主端口 发布，要么开启 fw 策略里的 docker.enabled 由 forward 链接管"
}
