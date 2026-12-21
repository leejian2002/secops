// store.go：daemon / 管理台 / CLI 共享的落盘状态。
//
// 四个文件都放在数据目录（默认 /var/lib/secops），都含原始 IP，因此固定 0600：
//
//	scanwatch-state.json    滑窗状态快照（daemon 写，重启续用）
//	scanwatch-events.json   近期可疑事件环形缓冲（daemon 写，Web/CLI 读）
//	scanwatch-ignored.json  忽略名单（Web/CLI 写，daemon 每轮重读）
//	scanwatch-status.json   运行态（每个日志源的 offset/错误/累计计数）
//
// 之所以用"文件 + 原子 rename"而不是塞进 state.db：state.db 由情报源同步与
// geo 构建共用一个 JSON 文档，扫描事件是高频、可丢弃的观测数据，混在一起会让
// 每次事件都重写整份数据库，也让"删掉一个文件即可清空观测数据"变得不可能。
package scanwatch

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// maxRecords 是事件环形缓冲上限；超过后最旧的记录被淘汰。
const maxRecords = 300

// Record 是一条落库的可疑事件（在 Event 之上补充展示字段）。
//
// Event 里的 IP 是原始地址（这是本机自己的观测数据，只在本机落盘）；
// 写审计与发告警时一律用脱敏后的形式。
type Record struct {
	Event
	DetectedAt time.Time `json:"detected_at"`
	// Trust 是 rDNS 三态：verified | mismatch | unknown；未开 rdns 时为空。
	Trust      string `json:"trust,omitempty"`
	RDNSReason string `json:"rdns_reason,omitempty"`
}

// StateFilePath 返回滑窗快照路径。
func StateFilePath(stateDir string) string {
	return filepath.Join(stateDir, "scanwatch-state.json")
}

// EventStorePath 返回事件环形缓冲路径。
func EventStorePath(stateDir string) string {
	return filepath.Join(stateDir, "scanwatch-events.json")
}

// IgnoreListPath 返回忽略名单路径。
func IgnoreListPath(stateDir string) string {
	return filepath.Join(stateDir, "scanwatch-ignored.json")
}

// StatusPath 返回运行态路径。
func StatusPath(stateDir string) string {
	return filepath.Join(stateDir, "scanwatch-status.json")
}

// OffsetPath 按日志路径派生 offset 文件，避免多个日志源共用一个游标。
func OffsetPath(stateDir, logPath string) string {
	sum := sha1.Sum([]byte(logPath))
	return filepath.Join(stateDir, "scanwatch-offset-"+hex.EncodeToString(sum[:])[:12]+".json")
}

// EventStore 是近期可疑事件的环形缓冲。
type EventStore struct {
	Version   int       `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
	// Total 是累计检出条数（含已被环形缓冲淘汰的）。
	Total  int      `json:"total"`
	Events []Record `json:"events"`
}

// LoadEventStore 读取事件库；文件不存在时返回空库。
func LoadEventStore(path string) (*EventStore, error) {
	s := &EventStore{Version: 1}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	if len(b) > 8<<20 {
		return nil, fmt.Errorf("%s 异常过大（%d 字节），拒绝加载", path, len(b))
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("解析 %s 失败: %w", path, err)
	}
	if s.Version == 0 {
		s.Version = 1
	}
	return s, nil
}

// Add 追加事件（新的在前），并维护环形缓冲上限。
func (s *EventStore) Add(recs []Record, now time.Time) {
	if len(recs) == 0 {
		return
	}
	all := make([]Record, 0, len(recs)+len(s.Events))
	all = append(all, recs...)
	all = append(all, s.Events...)
	if len(all) > maxRecords {
		all = all[:maxRecords]
	}
	s.Events = all
	s.Total += len(recs)
	s.UpdatedAt = now.UTC()
}

// Recent 返回最近的 n 条事件（n<=0 时返回全部）。
func (s *EventStore) Recent(n int) []Record {
	if n <= 0 || n > len(s.Events) {
		return append([]Record(nil), s.Events...)
	}
	return append([]Record(nil), s.Events[:n]...)
}

// Save 原子写入（0600）。
func (s *EventStore) Save(path string) error {
	s.Version = 1
	return writeJSON0600(path, s)
}

// IgnoreList 是"不再告警"的 IP 名单（只影响 scanwatch，不动防火墙）。
type IgnoreList struct {
	Version   int       `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
	IPs       []string  `json:"ips"`
}

// LoadIgnoreList 读取忽略名单；不存在时返回空名单。
func LoadIgnoreList(path string) (*IgnoreList, error) {
	l := &IgnoreList{Version: 1}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return l, nil
		}
		return nil, err
	}
	if len(b) > 1<<20 {
		return nil, fmt.Errorf("%s 异常过大（%d 字节），拒绝加载", path, len(b))
	}
	if err := json.Unmarshal(b, l); err != nil {
		return nil, fmt.Errorf("解析 %s 失败: %w", path, err)
	}
	if l.Version == 0 {
		l.Version = 1
	}
	return l, nil
}

// Contains 判断 IP 是否在忽略名单里。
func (l *IgnoreList) Contains(ip string) bool {
	for _, x := range l.IPs {
		if x == ip {
			return true
		}
	}
	return false
}

// LoadIgnoreIPSet 加载忽略名单并转成 IP 集合，供报告统计过滤使用。
// 文件不存在或解析失败时返回 nil（不阻断报告生成）。
func LoadIgnoreIPSet(stateDir string) map[string]bool {
	l, err := LoadIgnoreList(IgnoreListPath(stateDir))
	if err != nil || l == nil {
		return nil
	}
	m := make(map[string]bool, len(l.IPs))
	for _, ip := range l.IPs {
		m[ip] = true
	}
	return m
}

// Set 添加/移除一个 IP，返回是否发生变化。
func (l *IgnoreList) Set(ip string, on bool) bool {
	if l.Contains(ip) == on {
		return false
	}
	if on {
		l.IPs = append(l.IPs, ip)
	} else {
		out := l.IPs[:0]
		for _, x := range l.IPs {
			if x != ip {
				out = append(out, x)
			}
		}
		l.IPs = out
	}
	sort.Strings(l.IPs)
	l.UpdatedAt = time.Now().UTC()
	return true
}

// Save 原子写入（0600）。
func (l *IgnoreList) Save(path string) error {
	l.Version = 1
	return writeJSON0600(path, l)
}

// SourceStatus 是单个日志源的读取进度。
type SourceStatus struct {
	Path         string    `json:"path"`
	Offset       int64     `json:"offset"`
	Size         int64     `json:"size"`
	LastReadAt   time.Time `json:"last_read_at,omitempty"`
	Lines        int64     `json:"lines"`
	RotatedLines int       `json:"rotated_lines,omitempty"`
	LastError    string    `json:"last_error,omitempty"`
}

// Status 是 daemon 的运行态快照，供 CLI `scanwatch status` 与管理台读取。
type Status struct {
	UpdatedAt     time.Time      `json:"updated_at"`
	Enabled       bool           `json:"enabled"`
	PollSeconds   int            `json:"poll_seconds"`
	Sources       []SourceStatus `json:"sources"`
	ParsedLines   int64          `json:"parsed_lines"`
	UnparsedLines int64          `json:"unparsed_lines"`
	TrackedIPs    int            `json:"tracked_ips"`
	TotalDetected int            `json:"total_detected"`
	LastError     string         `json:"last_error,omitempty"`
}

// LoadStatus 读取运行态；不存在时返回零值（不代表 daemon 在跑）。
func LoadStatus(path string) (*Status, error) {
	s := &Status{}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	if len(b) > 1<<20 {
		return nil, fmt.Errorf("%s 异常过大（%d 字节），拒绝加载", path, len(b))
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("解析 %s 失败: %w", path, err)
	}
	return s, nil
}

// Save 原子写入（0600）。
func (s *Status) Save(path string) error { return writeJSON0600(path, s) }

// SaveStateFile 把快照原子写入 0600 文件。
func SaveStateFile(path string, st State) error { return writeJSON0600(path, st) }

// LoadStateFile 读取快照；不存在时返回空快照。
func LoadStateFile(path string) (State, error) {
	var st State
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return State{}, nil
		}
		return State{}, err
	}
	if len(b) > 16<<20 {
		return State{}, fmt.Errorf("%s 异常过大（%d 字节），拒绝加载", path, len(b))
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return State{}, fmt.Errorf("解析 %s 失败: %w", path, err)
	}
	return st, nil
}

func writeJSON0600(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
