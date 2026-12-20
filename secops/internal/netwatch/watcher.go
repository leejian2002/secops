package netwatch

import (
	"fmt"
	"math"
	"sort"
	"sync"
	"time"
)

// Config 是端口扫描判定阈值；零值由 New 补默认。
type Config struct {
	Window   time.Duration // 滑窗，默认 5m
	MinPorts int           // 不同目标端口数下限（严格大于），默认 20
	MinConns int           // 连接总量下限（严格大于），默认 30
	Proto    string        // 仅统计该协议（默认 tcp，空 = 全协议）
	Cooldown time.Duration // 同 IP 静默期，默认 30m
	MaxIPs   int           // 状态表上限，默认 50000
}

func (c Config) withDefaults() Config {
	if c.Window <= 0 {
		c.Window = 5 * time.Minute
	}
	if c.MinPorts <= 0 {
		c.MinPorts = 20
	}
	if c.MinConns <= 0 {
		c.MinConns = 30
	}
	if c.Proto == "" {
		c.Proto = "tcp"
	}
	if c.Cooldown <= 0 {
		c.Cooldown = 30 * time.Minute
	}
	if c.MaxIPs <= 0 {
		c.MaxIPs = 50000
	}
	return c
}

// Event 是一次端口扫描判定结果。
type Event struct {
	Kind            string    `json:"kind"` // portscan
	IP              string    `json:"ip"`
	WindowStart     time.Time `json:"window_start"`
	WindowEnd       time.Time `json:"window_end"`
	TotalConns      int       `json:"total_conns"`
	DistinctPorts   int       `json:"distinct_ports"`
	DistinctTargets int       `json:"distinct_targets"`
	PortSpan        int       `json:"port_span"`
	Entropy         float64   `json:"entropy"`
	Proto           string    `json:"proto"`
	Samples         int       `json:"samples,omitempty"`
	Note            string    `json:"note,omitempty"`
	// Procs 是该 IP 窗口内涉及的本机进程（去重，便于用户判断是否为正常业务）。
	Procs []ProcInfo `json:"procs,omitempty"`
}

// ipState 是单个源 IP 在滑窗内的连接统计。
type ipState struct {
	ports   map[uint16]int      // 目标端口 → 连接次数
	targets map[string]struct{} // 不同目标 IP
	procs   map[string]ProcInfo // 进程名+PID → 进程（去重聚合）
	conns   int
	first   time.Time
	last    time.Time
}

// Watcher 维护按源 IP 的滑窗状态。并发安全。
type Watcher struct {
	cfg   Config
	mu    sync.Mutex
	perIP map[string]*ipState
	last  map[string]time.Time // ip → 上次产出时间
}

// New 创建 Watcher。
func New(cfg Config) *Watcher {
	return &Watcher{
		cfg:   cfg.withDefaults(),
		perIP: map[string]*ipState{},
		last:  map[string]time.Time{},
	}
}

// Add 处理一条连接，返回新产生的可疑事件（可能为空）。
func (w *Watcher) Add(c Conn) []Event {
	w.mu.Lock()
	defer w.mu.Unlock()

	if c.SrcIP == "" || c.At.IsZero() {
		return nil
	}
	// 协议过滤
	if w.cfg.Proto != "" && c.Proto != w.cfg.Proto {
		return nil
	}
	if len(w.perIP) >= w.cfg.MaxIPs {
		w.evictOldest()
	}
	st := w.perIP[c.SrcIP]
	if st == nil {
		st = &ipState{
			ports:   map[uint16]int{},
			targets: map[string]struct{}{},
			procs:   map[string]ProcInfo{},
		}
		w.perIP[c.SrcIP] = st
	}
	st.conns++
	st.ports[c.DstPort]++
	if c.DstIP != "" {
		st.targets[c.DstIP] = struct{}{}
	}
	if c.Proc.PID != 0 {
		st.procs[procKey(c.Proc)] = c.Proc
	}
	if st.first.IsZero() || c.At.Before(st.first) {
		st.first = c.At
	}
	if c.At.After(st.last) {
		st.last = c.At
	}

	// 滑窗：丢弃窗口外的旧连接（按时间裁剪端口计数）
	cut := c.At.Add(-w.cfg.Window)
	// conntrack 采样没有逐条时间戳，只有窗口边界；用 last 估算裁剪。
	// 这里采用"超窗即整 IP 淘汰"的保守策略：若该 IP 最近一次连接已超出窗口，
	// 直接清空其状态，避免陈旧连接长期撑大统计。
	if st.last.Before(cut) {
		delete(w.perIP, c.SrcIP)
		return nil
	}

	// 判定：严格大于两个阈值
	if st.conns > w.cfg.MinConns && len(st.ports) > w.cfg.MinPorts {
		if w.allow(c.SrcIP, c.At) {
			ev := Event{
				Kind:            "portscan",
				IP:              c.SrcIP,
				WindowStart:     st.first,
				WindowEnd:       st.last,
				TotalConns:      st.conns,
				DistinctPorts:   len(st.ports),
				DistinctTargets: len(st.targets),
				Proto:           c.Proto,
				Samples:         st.conns,
			}
			ev.PortSpan = portSpan(st.ports)
			ev.Entropy = round3(portEntropy(st.ports))
			ev.Procs = procsSlice(st.procs)
			ev.Note = fmt.Sprintf("%d 次连接覆盖 %d 个不同端口（>%d），目标 %d 个（阈值连接 >%d、端口 >%d）",
				st.conns, len(st.ports), w.cfg.MinPorts, len(st.targets), w.cfg.MinConns, w.cfg.MinPorts)
			return []Event{ev}
		}
	}
	return nil
}

// allow 做同 IP 静默期控制：一个窗口只产出一次，避免刷屏。
func (w *Watcher) allow(ip string, at time.Time) bool {
	if t, ok := w.last[ip]; ok && at.Sub(t) < w.cfg.Cooldown {
		return false
	}
	w.last[ip] = at
	return true
}

// evictOldest 在状态表满时清掉最久没有活动的 IP。
func (w *Watcher) evictOldest() {
	var oldestKey string
	var oldest time.Time
	for ip, st := range w.perIP {
		if oldestKey == "" || st.last.Before(oldest) {
			oldestKey, oldest = ip, st.last
		}
	}
	if oldestKey != "" {
		delete(w.perIP, oldestKey)
	}
}

// TrackedIPs 返回当前状态表里的 IP 数。
func (w *Watcher) TrackedIPs() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.perIP)
}

// portSpan 返回端口覆盖跨度（最大-最小端口）。
func portSpan(ports map[uint16]int) int {
	if len(ports) == 0 {
		return 0
	}
	var min, max uint16
	first := true
	for p := range ports {
		if first {
			min, max = p, p
			first = false
			continue
		}
		if p < min {
			min = p
		}
		if p > max {
			max = p
		}
	}
	return int(max) - int(min)
}

// portEntropy 返回端口分布的香农熵（bit）。端口越分散，熵越高。
func portEntropy(ports map[uint16]int) float64 {
	total := 0
	for _, c := range ports {
		total += c
	}
	if total == 0 {
		return 0
	}
	n := float64(len(ports))
	// 均匀分布时的熵为 log2(n)，这里归一化到 [0,1]
	maxEnt := math.Log2(n)
	if maxEnt == 0 {
		return 0
	}
	var ent float64
	for _, c := range ports {
		p := float64(c) / float64(total)
		ent -= p * math.Log2(p)
	}
	return ent / maxEnt
}

// ---- 快照与恢复 ----

// State 是 Watcher 的快照，落盘后重启可续算。
type State struct {
	UpdatedAt time.Time         `json:"updated_at"`
	IPs       map[string]ipRec  `json:"ips"`
	Last      map[string]string `json:"last,omitempty"` // ip → RFC3339
}

type ipRec struct {
	Ports   map[uint16]int `json:"ports"`
	Targets []string       `json:"targets"`
	Procs   []ProcInfo     `json:"procs,omitempty"`
	Conns   int            `json:"conns"`
	First   time.Time      `json:"first"`
	Last    time.Time      `json:"last"`
}

// Snapshot 生成当前状态快照。
func (w *Watcher) Snapshot(now time.Time) State {
	w.mu.Lock()
	defer w.mu.Unlock()
	st := State{UpdatedAt: now.UTC(), IPs: map[string]ipRec{}}
	for ip, s := range w.perIP {
		rec := ipRec{
			Ports:   map[uint16]int{},
			Targets: make([]string, 0, len(s.targets)),
			Procs:   procsSlice(s.procs),
			Conns:   s.conns,
			First:   s.first,
			Last:    s.last,
		}
		for p, c := range s.ports {
			rec.Ports[p] = c
		}
		for t := range s.targets {
			rec.Targets = append(rec.Targets, t)
		}
		sort.Strings(rec.Targets)
		st.IPs[ip] = rec
	}
	st.Last = map[string]string{}
	for ip, t := range w.last {
		st.Last[ip] = t.UTC().Format(time.RFC3339)
	}
	return st
}

// Restore 从快照恢复状态。
func (w *Watcher) Restore(st State, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.perIP = map[string]*ipState{}
	w.last = map[string]time.Time{}
	for ip, rec := range st.IPs {
		s := &ipState{
			ports:   rec.Ports,
			targets: map[string]struct{}{},
			procs:   map[string]ProcInfo{},
			conns:   rec.Conns,
			first:   rec.First,
			last:    rec.Last,
		}
		for _, t := range rec.Targets {
			s.targets[t] = struct{}{}
		}
		for _, p := range rec.Procs {
			s.procs[procKey(p)] = p
		}
		w.perIP[ip] = s
	}
	for ip, ts := range st.Last {
		if t, err := time.Parse(time.RFC3339, ts); err == nil {
			w.last[ip] = t
		}
	}
}

func round3(f float64) float64 {
	return math.Round(f*1000) / 1000
}

// procKey 生成进程去重键。
func procKey(p ProcInfo) string {
	return itoa(p.PID) + "|" + p.Name
}

// procsSlice 把去重后的进程映射转成按 PID 升序的切片。
func procsSlice(m map[string]ProcInfo) []ProcInfo {
	if len(m) == 0 {
		return nil
	}
	out := make([]ProcInfo, 0, len(m))
	for _, p := range m {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}
