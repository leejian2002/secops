// Package store 提供运行期状态（情报条目、GeoIP 集合、最近一次应用记录）的持久化。
//
// 状态用单个 JSON 文件 + 原子写（临时文件 → fsync → rename），避免出现半个文件；
// 并发用 O_EXCL 锁文件做互斥（骨架阶段够用，v0.3 换 SQLite WAL）。
package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// FeedState 是一个情报源的落地状态。
type FeedState struct {
	URL       string    `json:"url"`
	License   string    `json:"license"`
	ETag      string    `json:"etag,omitempty"`
	Shasum    string    `json:"sha256,omitempty"`
	Count     int       `json:"count"`
	UpdatedAt time.Time `json:"updated_at"`
	LastError string    `json:"last_error,omitempty"`
	// Entries 归一化后的 CIDR 文本（v4 与 v6 混存，渲染时按族拆分）
	Entries []string `json:"entries"`
}

// GeoState 是一个 GeoIP 集合（按国家或国家+省州聚合后）。
type GeoState struct {
	Key     string    `json:"key"`
	Mode    string    `json:"mode"`
	Source  string    `json:"source"`
	BuiltAt time.Time `json:"built_at"`
	Entries []string  `json:"entries"`
}

// ApplyRecord 记录最近一次规则生效，便于"重启后知道上一版长什么样"。
type ApplyRecord struct {
	SnapshotID string         `json:"snapshot_id"`
	Table      string         `json:"table"`
	At         time.Time      `json:"at"`
	Counts     map[string]int `json:"counts"`
}

// State 是全部运行期状态。
type State struct {
	Version int                  `json:"version"`
	Feeds   map[string]FeedState `json:"feeds"`
	Geo     map[string]GeoState  `json:"geo"`
	Apply   *ApplyRecord         `json:"apply,omitempty"`
}

// Load 读取状态；文件不存在时返回空状态。
func Load(path string) (*State, error) {
	s := &State{Version: 1, Feeds: map[string]FeedState{}, Geo: map[string]GeoState{}}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("状态文件损坏 %s: %w", path, err)
	}
	if s.Feeds == nil {
		s.Feeds = map[string]FeedState{}
	}
	if s.Geo == nil {
		s.Geo = map[string]GeoState{}
	}
	return s, nil
}

// Save 原子写入。
func (s *State) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Lock 获取状态互斥锁，返回解锁函数。
func Lock(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, ".state.lock")
	for i := 0; i < 50; i++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			f.Close()
			return func() { os.Remove(path) }, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		// 陈旧锁：持有超过 30s 视为残留
		if st, serr := os.Stat(path); serr == nil && time.Since(st.ModTime()) > 30*time.Second {
			os.Remove(path)
			continue
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil, fmt.Errorf("获取状态锁超时（%s）", path)
}
