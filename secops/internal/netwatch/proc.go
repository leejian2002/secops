// proc.go：为网络层连接补齐"本机进程归属"信息。
//
// conntrack / nft 日志只给 5 元组，不带进程。这里复用 ss -tunp 的思路：
//   - 读 /proc/net/tcp{,6}、/proc/net/udp{,6}，把每个本机 socket 的
//     4 元组（双向都登记）映射到 socket inode；
//   - 扫描 /proc/<pid>/fd/，readlink 出 socket:[inode]，建立 inode → 进程；
//   - 给定一条 Conn，按 5 元组查 socket 表拿到 inode，再查进程。
//
// 结果缓存在内存，按 ttl 重建，避免每轮轮询都全量扫 /proc。
// 非 Linux（无 /proc/net）时所有解析返回空，不影响端口扫描判定主流程。
package netwatch

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProcInfo 是连接对应的本机进程。
type ProcInfo struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
}

// procResolver 维护 socket 4 元组 → 进程 的映射，带 TTL 缓存。
type procResolver struct {
	mu      sync.Mutex
	sockets map[string]ProcInfo // key → 进程
	builtAt time.Time
	ttl     time.Duration
}

// NewProcResolver 创建进程解析器。ttl<=0 时默认 15 秒。
func NewProcResolver(ttl time.Duration) *procResolver {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	return &procResolver{ttl: ttl}
}

// Resolve 返回连接对应的本机进程；未匹配到时返回 (ProcInfo{}, false)。
func (r *procResolver) Resolve(c Conn) (ProcInfo, bool) {
	if c.SrcIP == "" && c.DstIP == "" {
		return ProcInfo{}, false
	}
	r.mu.Lock()
	if r.sockets == nil || time.Since(r.builtAt) > r.ttl {
		r.mu.Unlock()
		r.rebuild()
		r.mu.Lock()
	}
	p, ok := r.sockets[socketKey(c)]
	r.mu.Unlock()
	return p, ok
}

// rebuild 重建 socket→进程映射：先扫 /proc/net 拿 inode，再扫 /proc 拿进程。
func (r *procResolver) rebuild() {
	inodes := map[string]int64{} // socket key → inode
	for _, f := range []struct {
		path  string
		proto string
	}{
		{"/proc/net/tcp", "tcp"},
		{"/proc/net/tcp6", "tcp"},
		{"/proc/net/udp", "udp"},
		{"/proc/net/udp6", "udp"},
	} {
		scanProcNetSockets(f.path, f.proto, inodes)
	}

	procByInode := map[int64]ProcInfo{}
	scanProcFds(procByInode)

	sockets := make(map[string]ProcInfo, len(inodes))
	for key, ino := range inodes {
		if p, ok := procByInode[ino]; ok {
			sockets[key] = p
		}
	}
	r.mu.Lock()
	r.sockets = sockets
	r.builtAt = time.Now()
	r.mu.Unlock()
}

// socketKey 生成连接的双向查询键（src/dst 两个方向都登记，便于匹配本机 socket）。
func socketKey(c Conn) string {
	return c.SrcIP + "|" + itoa(int(c.SrcPort)) + "|" + c.DstIP + "|" + itoa(int(c.DstPort)) + "|" + c.Proto
}

// scanProcNetSockets 读一个 /proc/net/{tcp,udp}{,6} 文件，把每条 socket 的
// 双向 4 元组登记到 inodes（值 = inode）。
func scanProcNetSockets(path, proto string, inodes map[string]int64) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == ' ' || line[0] == '#' {
			continue
		}
		// 列：sl local_address rem_address st ... inode ...
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[0] == "sl" {
			continue
		}
		local, remote := fields[1], fields[2]
		li, lp := splitHexAddr(local)
		ri, rp := splitHexAddr(remote)
		if li == "" || ri == "" {
			continue
		}
		ino, err := strconv.ParseInt(fields[9], 10, 64)
		if err != nil {
			continue
		}
		// 双向登记，匹配时无论 conntrack 把本机放 src 还是 dst 都能命中。
		inodes[li+"|"+lp+"|"+ri+"|"+rp+"|"+proto] = ino
		inodes[ri+"|"+rp+"|"+li+"|"+lp+"|"+proto] = ino
	}
}

// splitHexAddr 拆 "hexIP:hexPort" → (点分 IP, 十进制端口字符串)。
// IPv4 8 位 hex（小端），IPv6 32 位 hex。转换失败返回空。
func splitHexAddr(addr string) (ip, port string) {
	idx := strings.LastIndex(addr, ":")
	if idx <= 0 || idx == len(addr)-1 {
		return "", ""
	}
	hexIP, hexPort := addr[:idx], addr[idx+1:]
	p, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return "", ""
	}
	return hexIPToDotted(hexIP), strconv.FormatUint(p, 10)
}

// hexIPToDotted 把 /proc/net 里的十六进制 IP 转成点分十进制。
// IPv4：8 位 hex，小端；IPv6：32 位 hex，4 个 32 位字小端。
func hexIPToDotted(h string) string {
	switch len(h) {
	case 8: // IPv4
		n, err := strconv.ParseUint(h, 16, 32)
		if err != nil {
			return ""
		}
		return strconv.Itoa(int(n&0xff)) + "." +
			strconv.Itoa(int((n>>8)&0xff)) + "." +
			strconv.Itoa(int((n>>16)&0xff)) + "." +
			strconv.Itoa(int((n>>24)&0xff))
	case 32: // IPv6
		b := make([]byte, 16)
		for i := 0; i < 4; i++ {
			w, err := strconv.ParseUint(h[i*8:(i+1)*8], 16, 32)
			if err != nil {
				return ""
			}
			b[i*4] = byte(w)
			b[i*4+1] = byte(w >> 8)
			b[i*4+2] = byte(w >> 16)
			b[i*4+3] = byte(w >> 24)
		}
		// 用标准库格式化，压缩零段。
		return formatIPv6(b)
	default:
		return ""
	}
}

// formatIPv6 把 16 字节按 RFC 5952 压缩成点分形式（不依赖 net 包的 String，
// 避免引入额外格式差异；这里直接拼，够用且可控）。
func formatIPv6(b []byte) string {
	// 找最长的全零段（按 16 位段）。
	words := make([]uint16, 8)
	for i := 0; i < 8; i++ {
		words[i] = uint16(b[i*2])<<8 | uint16(b[i*2+1])
	}
	bestStart, bestLen := -1, 0
	i := 0
	for i < 8 {
		if words[i] == 0 {
			j := i
			for j < 8 && words[j] == 0 {
				j++
			}
			if j-i > bestLen {
				bestStart, bestLen = i, j-i
			}
			i = j
		} else {
			i++
		}
	}
	if bestLen < 2 {
		bestStart, bestLen = -1, 0
	}
	var parts []string
	for i := 0; i < 8; {
		if i == bestStart {
			parts = append(parts, "")
			i += bestLen
			if i < 8 {
				parts = append(parts, "")
			}
			continue
		}
		parts = append(parts, strconv.FormatUint(uint64(words[i]), 16))
		i++
	}
	return strings.Join(parts, ":")
}

// scanProcFds 扫描 /proc/<pid>/fd/，建立 inode → 进程映射。
// 读不到的进程（权限/已退出）跳过，不影响其它。
func scanProcFds(out map[int64]ProcInfo) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		name := readProcComm(pid)
		fdDir := filepath.Join("/proc", e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
				continue
			}
			ino, err := strconv.ParseInt(link[len("socket:["):len(link)-1], 10, 64)
			if err != nil {
				continue
			}
			if _, ok := out[ino]; !ok {
				out[ino] = ProcInfo{PID: pid, Name: name}
			}
		}
	}
}

// readProcComm 读 /proc/<pid>/comm（进程名，截断到 15 字节）。
func readProcComm(pid int) string {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
