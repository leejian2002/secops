// Package netwatch 从网络层连接记录里识别"疑似端口扫描"的源 IP。
//
// 定位（与 scanwatch 平级、互补）：scanwatch 看 nginx access log（应用层），
// netwatch 看 conntrack / nft 日志（网络层）。只读、只产出可疑事件，
// 不写防火墙、不调用 fail2ban。
//
// 判定依据：滑窗内同一源 IP 的连接数 > 阈值 且 扫描的不同目标端口数 > 阈值。
// 误报治理复用 scanwatch 的白名单/忽略名单。
package netwatch

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"secops/internal/scanwatch"
)

// Conn 是一条网络连接观测记录（从 conntrack 或 nft 日志中解析出）。
type Conn struct {
	SrcIP   string    `json:"src_ip"`
	DstIP   string    `json:"dst_ip"`
	DstPort uint16    `json:"dst_port"`
	SrcPort uint16    `json:"src_port"`
	Proto   string    `json:"proto"` // tcp / udp / icmp
	State   string    `json:"state"` // conntrack 有；nft 日志可为空
	At      time.Time `json:"at"`
	// Proc 是本机持有该连接 socket 的进程（来自 /proc，可能为空）。
	Proc ProcInfo `json:"proc,omitempty"`
}

// Source 是网络层数据源的抽象。每种采集器实现此接口。
type Source interface {
	// Poll 拉取一批连接记录。
	Poll() ([]Conn, error)
	// Name 返回数据源名称（用于状态展示）。
	Name() string
	// Close 释放资源。
	Close() error
}

// ---- conntrack 采集器 ----

// conntrackSource 读 /proc/net/nf_conntrack 做采样。
//
// /proc/net/nf_conntrack 是 proc 文件，每次读取都是全量当前条目；
// 增量靠哈希去重：已见过的 flow 不再重复返回，只返回新出现的连接。
type conntrackSource struct {
	path string
	mu   sync.Mutex
	seen map[string]struct{}
}

// NewConntrackSource 创建 conntrack 采集器。path 为空时默认 /proc/net/nf_conntrack。
func NewConntrackSource(path string) Source {
	if path == "" {
		path = "/proc/net/nf_conntrack"
	}
	return &conntrackSource{path: path, seen: map[string]struct{}{}}
}

func (s *conntrackSource) Name() string { return "conntrack" }

func (s *conntrackSource) Close() error { return nil }

// Poll 读取 conntrack 表，返回新出现的连接。
func (s *conntrackSource) Poll() ([]Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f, err := os.Open(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("conntrack 文件不存在: %s", s.path)
		}
		return nil, err
	}
	defer f.Close()

	now := time.Now()
	var out []Conn
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		c, ok := parseConntrackLine(line)
		if !ok {
			continue
		}
		c.At = now
		h := flowHash(c)
		if _, dup := s.seen[h]; dup {
			continue
		}
		s.seen[h] = struct{}{}
		out = append(out, c)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// parseConntrackLine 解析一行 conntrack 记录。
//
// 格式示例：
//
//	ipv4 2 tcp      6 431982 ESTABLISHED src 192.168.1.1 dst 10.0.0.1 sport 54321 dport 22 [ASSURED] mark 0 use 1
//
// 按空白拆分后寻找 src/dst/sport/dport 键值对；proto 取第 3 列，state 取第 6 列。
func parseConntrackLine(line string) (Conn, bool) {
	fields := strings.Fields(line)
	if len(fields) < 11 {
		return Conn{}, false
	}
	proto := fields[2]
	state := ""
	if len(fields) > 5 {
		state = fields[5]
	}
	var src, dst, sport, dport string
	for i := 0; i < len(fields)-1; i++ {
		switch fields[i] {
		case "src":
			src = fields[i+1]
		case "dst":
			dst = fields[i+1]
		case "sport":
			sport = fields[i+1]
		case "dport":
			dport = fields[i+1]
		}
	}
	if src == "" || dst == "" {
		return Conn{}, false
	}
	sp, err1 := strconv.ParseUint(sport, 10, 16)
	dp, err2 := strconv.ParseUint(dport, 10, 16)
	if err1 != nil || err2 != nil {
		return Conn{}, false
	}
	return Conn{
		SrcIP:   src,
		DstIP:   dst,
		DstPort: uint16(dp),
		SrcPort: uint16(sp),
		Proto:   strings.ToLower(proto),
		State:   state,
	}, true
}

// ---- nft 日志采集器 ----

// nftLogSource 增量读取 nftables 日志文件，解析每行内核 netfilter 日志为 Conn。
//
// 复用 scanwatch.Tailer 的增量读取与轮转处理能力，支持 gzip 压缩历史段。
type nftLogSource struct {
	tailer   *scanwatch.Tailer
	gzip     bool
	parsed   int64
	unparsed int64
}

// NewNftLogSource 创建 nft 日志采集器。statePath 为空表示不持久化 offset。
func NewNftLogSource(path, statePath string) Source {
	return &nftLogSource{tailer: scanwatch.NewTailer(path, statePath)}
}

func (s *nftLogSource) Name() string { return "nft-log" }

func (s *nftLogSource) Close() error { return nil }

// EnableGzip 打开顺带读取已轮转压缩日志的能力。
func (s *nftLogSource) EnableGzip(on bool) {
	s.tailer.EnableGzip(on)
	s.gzip = on
}

// Poll 增量读取新增日志行，返回解析出的连接。
func (s *nftLogSource) Poll() ([]Conn, error) {
	lines, err := s.tailer.Poll()
	if err != nil {
		return nil, err
	}
	if s.gzip {
		rot, rerr := s.tailer.PollRotated()
		if rerr != nil {
			// 压缩段损坏不致命，主日志仍正常返回。
			return lines2Conns(lines, s), nil
		}
		lines = append(lines, rot...)
	}
	return lines2Conns(lines, s), nil
}

func lines2Conns(lines []string, s *nftLogSource) []Conn {
	now := time.Now()
	var out []Conn
	for _, l := range lines {
		c, ok := parseNftLine(l)
		if !ok {
			s.unparsed++
			continue
		}
		s.parsed++
		c.At = now
		out = append(out, c)
	}
	return out
}

// parseNftLine 解析一行内核 netfilter 日志。
//
// 格式示例：
//
//	[ 1234.567890] IN=eth0 OUT= SRC=192.168.1.1 DST=10.0.0.1 PROTO=TCP SPT=54321 DPT=80
//
// 用前缀搜索提取 SRC/DST/PROTO/SPT/DPT；无端口的协议（如 ICMP）端口记为 0。
func parseNftLine(line string) (Conn, bool) {
	get := func(prefix string) string {
		idx := strings.Index(line, prefix+"=")
		if idx < 0 {
			return ""
		}
		val := line[idx+len(prefix)+1:]
		sp := strings.IndexByte(val, ' ')
		if sp < 0 {
			return val
		}
		return val[:sp]
	}
	src := get("SRC")
	dst := get("DST")
	if src == "" || dst == "" {
		return Conn{}, false
	}
	proto := strings.ToLower(get("PROTO"))
	if proto == "" {
		proto = "unknown"
	}
	sport, _ := strconv.ParseUint(get("SPT"), 10, 16)
	dport, _ := strconv.ParseUint(get("DPT"), 10, 16)
	return Conn{
		SrcIP:   src,
		DstIP:   dst,
		DstPort: uint16(dport),
		SrcPort: uint16(sport),
		Proto:   proto,
		State:   "",
	}, true
}

// flowHash 生成 5 元组哈希，用于 conntrack 增量去重。
func flowHash(c Conn) string {
	return fmt.Sprintf("%s|%s|%d|%d|%s", c.SrcIP, c.DstIP, c.SrcPort, c.DstPort, c.Proto)
}
