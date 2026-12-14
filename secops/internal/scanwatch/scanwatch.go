// Package scanwatch 从 nginx access log 里识别"疑似扫描"的源 IP。
//
// 定位（C 批 MVP）：只读日志、只产出可疑事件，不写防火墙、不调用 fail2ban。
// 判定依据两条：
//  1. 5 分钟滑窗内同一 IP 请求总量 >30 且 4xx+5xx 占比 >80%（扫描器特征：大量 404/403）；
//  2. 请求间隔高度规律（变异系数 CV 很小）——人不会以固定节拍点页面。
//
// 误报治理：可选的 rDNS 正反查（见 internal/rdns）只做"降权/标注"，
// 不会被本包用来直接封禁；善意爬虫（Googlebot 等）同样会触发阈值。
package scanwatch

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Line 是从一行 access log 里解析出的请求。
type Line struct {
	IP     string
	Time   time.Time
	Method string
	Path   string
	Status int
	UA     string
}

// log_format secops / combined 通用：
// <ip> - <user> [<time>] "<METHOD> <path> HTTP/x" <status> <bytes> "<referer>" "<ua>" ...
var lineRe = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^"]*?) [^"]*" (\d{3}) \d+ "[^"]*" "([^"]*)"`)

// ParseLine 解析一行日志；不匹配返回 false（多行日志、错误行直接跳过）。
func ParseLine(s string) (Line, bool) {
	m := lineRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return Line{}, false
	}
	ts, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
	if err != nil {
		return Line{}, false
	}
	status, err := strconv.Atoi(m[5])
	if err != nil {
		return Line{}, false
	}
	return Line{IP: m[1], Time: ts, Method: m[3], Path: m[4], Status: status, UA: m[6]}, true
}

// Config 是判定阈值；零值由 New 补默认。
type Config struct {
	Window           time.Duration // 滑窗，默认 5m
	MinRequests      int           // 总量下限（严格大于），默认 30
	ErrorRatio       float64       // 4xx+5xx 占比下限（严格大于），默认 0.8
	RhythmMinSamples int           // 算节奏所需的最小间隔样本，默认 8
	RhythmCV         float64       // 变异系数上限，默认 0.25
	Cooldown         time.Duration // 同 IP 同类型事件的静默期，默认 30m
	MaxIPs           int           // 状态表上限（防单机打爆内存），默认 50000
}

func (c Config) withDefaults() Config {
	if c.Window <= 0 {
		c.Window = 5 * time.Minute
	}
	if c.MinRequests <= 0 {
		c.MinRequests = 30
	}
	if c.ErrorRatio <= 0 {
		c.ErrorRatio = 0.8
	}
	if c.RhythmMinSamples <= 0 {
		c.RhythmMinSamples = 8
	}
	if c.RhythmCV <= 0 {
		c.RhythmCV = 0.25
	}
	if c.Cooldown <= 0 {
		c.Cooldown = 30 * time.Minute
	}
	if c.MaxIPs <= 0 {
		c.MaxIPs = 50000
	}
	return c
}

// Event 是一次可疑判定结果。
type Event struct {
	Kind        string    `json:"kind"` // scan | rhythm
	IP          string    `json:"ip"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	Total       int       `json:"total"`
	Status2xx   int       `json:"status_2xx"`
	Status3xx   int       `json:"status_3xx"`
	Status4xx   int       `json:"status_4xx"`
	Status5xx   int       `json:"status_5xx"`
	ErrorRatio  float64   `json:"error_ratio"`
	// CV 是请求间隔的变异系数（越小越像机器）；Entropy 是间隔分桶的香农熵（bit）。
	// 用指针是为了区分"没有节奏数据"与"CV=0"（完全等间隔，最像机器）。
	CV      *float64 `json:"interval_cv,omitempty"`
	Entropy *float64 `json:"interval_entropy_bits,omitempty"`
	Samples int      `json:"interval_samples,omitempty"`
	UA      string   `json:"ua,omitempty"`
	Note    string   `json:"note,omitempty"`
}

type entry struct {
	ts     time.Time
	status int
}

type ipState struct {
	entries   []entry
	intervals []time.Duration
	last      time.Time
	ua        string
}

// Watcher 维护按 IP 的滑窗状态。并发安全。
type Watcher struct {
	cfg   Config
	mu    sync.Mutex
	perIP map[string]*ipState
	last  map[string]time.Time // ip|kind → 上次产出时间
}

// New 创建 Watcher。
func New(cfg Config) *Watcher {
	return &Watcher{
		cfg:   cfg.withDefaults(),
		perIP: map[string]*ipState{},
		last:  map[string]time.Time{},
	}
}

// Add 处理一条请求，返回新产生的可疑事件（可能为空）。
func (w *Watcher) Add(l Line) []Event {
	w.mu.Lock()
	defer w.mu.Unlock()

	if l.IP == "" || l.Time.IsZero() {
		return nil
	}
	if len(w.perIP) >= w.cfg.MaxIPs {
		w.evictOldest()
	}
	st := w.perIP[l.IP]
	if st == nil {
		st = &ipState{}
		w.perIP[l.IP] = st
	}
	st.entries = append(st.entries, entry{ts: l.Time, status: l.Status})
	if !st.last.IsZero() {
		if d := l.Time.Sub(st.last); d > 0 {
			st.intervals = append(st.intervals, d)
			if len(st.intervals) > 64 {
				st.intervals = st.intervals[len(st.intervals)-64:]
			}
		}
	}
	if l.Time.After(st.last) {
		st.last = l.Time
	}
	if l.UA != "" {
		st.ua = l.UA
	}

	// 滑窗：丢弃窗口外的旧记录
	cut := l.Time.Add(-w.cfg.Window)
	i := 0
	for i < len(st.entries) && st.entries[i].ts.Before(cut) {
		i++
	}
	if i > 0 {
		st.entries = append(st.entries[:0], st.entries[i:]...)
	}

	var evs []Event
	var s2, s3, s4, s5 int
	for _, e := range st.entries {
		switch {
		case e.status >= 200 && e.status < 300:
			s2++
		case e.status >= 300 && e.status < 400:
			s3++
		case e.status >= 400 && e.status < 500:
			s4++
		case e.status >= 500:
			s5++
		}
	}
	total := len(st.entries)
	if total > w.cfg.MinRequests && float64(s4+s5)/float64(total) > w.cfg.ErrorRatio {
		if w.allow(l.IP, "scan", l.Time) {
			ev := Event{
				Kind: "scan", IP: l.IP, Total: total,
				Status2xx: s2, Status3xx: s3, Status4xx: s4, Status5xx: s5,
				ErrorRatio: round3(float64(s4+s5) / float64(total)),
				UA:         st.ua,
				Note:       fmt.Sprintf("%d 次请求里 %d 次 4xx/5xx（>80%%，总量 >%d）", total, s4+s5, w.cfg.MinRequests),
			}
			ev.WindowStart, ev.WindowEnd = st.entries[0].ts, st.entries[total-1].ts
			evs = append(evs, ev)
		}
	}

	if len(st.intervals) >= w.cfg.RhythmMinSamples {
		cv, entropy := rhythm(st.intervals)
		if cv <= w.cfg.RhythmCV && w.allow(l.IP, "rhythm", l.Time) {
			ev := Event{
				Kind: "rhythm", IP: l.IP, Total: total,
				Status2xx: s2, Status3xx: s3, Status4xx: s4, Status5xx: s5,
				ErrorRatio: round3(float64(s4+s5) / float64(total)),
				CV:         floatPtr(round3(cv)), Entropy: floatPtr(round3(entropy)), Samples: len(st.intervals),
				UA:   st.ua,
				Note: fmt.Sprintf("相邻请求间隔几乎恒定（CV=%.3f，样本 %d）；人不会以固定节拍点页面", cv, len(st.intervals)),
			}
			if total > 0 {
				ev.WindowStart, ev.WindowEnd = st.entries[0].ts, st.entries[total-1].ts
			}
			evs = append(evs, ev)
		}
	}
	return evs
}

// allow 做同 IP 同类型的静默期控制：一个窗口只产出一次，避免刷屏。
func (w *Watcher) allow(ip, kind string, at time.Time) bool {
	key := ip + "|" + kind
	if t, ok := w.last[key]; ok && at.Sub(t) < w.cfg.Cooldown {
		return false
	}
	w.last[key] = at
	return true
}

// evictOldest 在状态表满时清掉最久没有活动的 IP（扫描器通常会换 IP，留着也没用）。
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

// rhythm 返回间隔的变异系数与分桶香农熵。
//
// CV = 标准差 / 均值：机器脚本的间隔高度一致（CV≈0），人工浏览波动大。
// 熵作为辅助指标：间隔集中在一两个桶时熵低。
func rhythm(intervals []time.Duration) (cv, entropy float64) {
	if len(intervals) == 0 {
		return 0, 0
	}
	var sum float64
	for _, d := range intervals {
		sum += d.Seconds()
	}
	mean := sum / float64(len(intervals))
	if mean == 0 {
		return 0, 0
	}
	var sq float64
	for _, d := range intervals {
		diff := d.Seconds() - mean
		sq += diff * diff
	}
	cv = math.Sqrt(sq/float64(len(intervals))) / mean

	// 分桶：<10ms、<100ms、<1s、<10s、其他
	buckets := [5]int{}
	for _, d := range intervals {
		ms := d.Milliseconds()
		switch {
		case ms < 10:
			buckets[0]++
		case ms < 100:
			buckets[1]++
		case ms < 1000:
			buckets[2]++
		case ms < 10000:
			buckets[3]++
		default:
			buckets[4]++
		}
	}
	n := float64(len(intervals))
	for _, c := range buckets {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return cv, entropy
}

func round3(f float64) float64 {
	return math.Round(f*1000) / 1000
}

func floatPtr(f float64) *float64 { return &f }
