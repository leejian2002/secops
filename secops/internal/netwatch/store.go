// store.go：netwatch daemon / 管理台 / CLI 共享的落盘状态。
//
// 与 scanwatch 同构：文件 + 原子 rename，固定 0600（含原始 IP，只本机落盘）。
//
//	netwatch-events.json   近期可疑事件环形缓冲（daemon 写，Web/CLI 读）
//	netwatch-status.json   运行态（每个数据源的读取进度/累计计数）
//	netwatch-state.json    滑窗状态快照（daemon 写，重启续用）
package netwatch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// maxRecords 是事件环形缓冲上限。
const maxRecords = 300

// Record 是一条落库的可疑事件（在 Event 之上补充展示字段）。
type Record struct {
	Event
	DetectedAt time.Time `json:"detected_at"`
	// Trust 是 rDNS 三态：verified | mismatch | unknown；未开 rdns 时为空。
	Trust      string `json:"trust,omitempty"`
	RDNSReason string `json:"rdns_reason,omitempty"`
}

// EventStorePath 返回事件环形缓冲路径。
func EventStorePath(stateDir string) string {
	return filepath.Join(stateDir, "netwatch-events.json")
}

// StatusPath 返回运行态路径。
func StatusPath(stateDir string) string {
	return filepath.Join(stateDir, "netwatch-status.json")
}

// StateFilePath 返回滑窗快照路径。
func StateFilePath(stateDir string) string {
	return filepath.Join(stateDir, "netwatch-state.json")
}

// EventStore 是近期可疑事件的环形缓冲。
type EventStore struct {
	Version   int       `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
	Total     int       `json:"total"`
	Events    []Record  `json:"events"`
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

// Add 追加事件（新的在前），维护环形缓冲上限。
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

// SourceStatus 是单个数据源的读取进度。
type SourceStatus struct {
	Name        string    `json:"name"`
	Offset      int64     `json:"offset,omitempty"`
	LastReadAt  time.Time `json:"last_read_at,omitempty"`
	Samples     int64     `json:"samples"`
	Unparsed    int64     `json:"unparsed,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
}

// Status 是 daemon 的运行态快照，供 CLI `netwatch status` 与管理台读取。
type Status struct {
	UpdatedAt     time.Time      `json:"updated_at"`
	Enabled       bool           `json:"enabled"`
	Source        string         `json:"source"`
	PollSeconds   int            `json:"poll_seconds"`
	Sources       []SourceStatus `json:"sources"`
	Samples       int64          `json:"samples"`
	UnparsedLines int64          `json:"unparsed_lines"`
	TrackedIPs    int            `json:"tracked_ips"`
	TotalDetected int            `json:"total_detected"`
	LastError     string         `json:"last_error,omitempty"`
}

// LoadStatus 读取运行态；不存在时返回零值。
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
