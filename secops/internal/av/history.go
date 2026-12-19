// history.go 持久化病毒扫描执行历史（方案 A：环形文件，保留 30 天 / 上限 1000 条）。
//
// 与 ScanState 的区别：ScanState 只保存当前调度游标，history 保存每一次扫描的关键结果，
// 供前端展示计划执行情况。写入策略与 ScanState 相同：临时文件 + rename 原子替换。
package av

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// historyMaxEntries 历史记录硬上限，超出按时间裁剪后仍超量则从头部截断。
	historyMaxEntries = 1000
	// historyRetentionDays 按时间保留的天数。
	historyRetentionDays = 30
)

// historyMu 串行化 AppendHistory 的读-改-写：
// 全盘 goroutine 与增量扫描可能并发完成，两个写入者交错会导致历史文件丢记录。
var historyMu sync.Mutex

// ScanHistoryEntry 是一次扫描的精简记录。
// 从 ScanReport 提取关键字段，不保存 Hits 明细，避免历史文件膨胀。
type ScanHistoryEntry struct {
	Mode           string     `json:"mode"`           // full | incremental | path
	Engine         string     `json:"engine,omitempty"`
	StartedAt      time.Time  `json:"started_at"`
	FinishedAt     time.Time  `json:"finished_at"`
	DurationMS     int64      `json:"duration_ms"`
	CandidateFiles int        `json:"candidate_files,omitempty"`
	HitCount       int        `json:"hit_count"`
	Status         string     `json:"status"`         // ok | error
	Error          string     `json:"error,omitempty"`
	Note           string     `json:"note,omitempty"`
}

// ScanHistory 是历史文件的顶层结构。
type ScanHistory struct {
	Version int               `json:"version"`
	Entries []ScanHistoryEntry `json:"entries"`
}

// HistoryPath 返回历史文件路径。
func HistoryPath(stateDir string) string {
	return filepath.Join(stateDir, "av-scan-history.json")
}

// LoadHistory 读取历史；文件不存在返回空历史。
func LoadHistory(path string) (ScanHistory, error) {
	h := ScanHistory{Version: 1, Entries: []ScanHistoryEntry{}}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return h, nil
		}
		return h, err
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return ScanHistory{Version: 1, Entries: []ScanHistoryEntry{}}, fmt.Errorf("扫描历史损坏 %s: %w", path, err)
	}
	if h.Version == 0 {
		h.Version = 1
	}
	if h.Entries == nil {
		h.Entries = []ScanHistoryEntry{}
	}
	return h, nil
}

// SaveHistory 原子写入历史，模式与 SaveScanState 一致。
func SaveHistory(path string, h ScanHistory) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".av-history-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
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
	if err := os.Chmod(name, 0o600); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// AppendHistory 追加一条扫描记录，按 30 天 / 1000 条裁剪后原子保存。
// 调用方只需传入 ScanReport 即可自动提取关键字段。
// 内部持有 historyMu，保证全盘与增量并发完成时读-改-写串行。
func AppendHistory(path string, rep ScanReport) error {
	historyMu.Lock()
	defer historyMu.Unlock()

	entry := ScanHistoryEntry{
		Mode:           rep.Mode,
		Engine:         rep.Engine,
		StartedAt:      rep.StartedAt,
		FinishedAt:     rep.FinishedAt,
		DurationMS:     rep.DurationMS,
		CandidateFiles: rep.CandidateFiles,
		HitCount:       len(rep.Hits),
		Note:           rep.EngineNote,
	}
	if rep.ScanError != "" {
		entry.Status = "error"
		entry.Error = rep.ScanError
	} else {
		entry.Status = "ok"
	}

	h, err := LoadHistory(path)
	if err != nil {
		// 历史损坏不阻止记录：以空历史继续，保留新记录。
		h = ScanHistory{Version: 1, Entries: []ScanHistoryEntry{}}
	}
	h.Entries = append(h.Entries, entry)
	h.Entries = trimHistory(h.Entries, time.Now())
	return SaveHistory(path, h)
}

// trimHistory 按保留天数和硬上限裁剪历史。
// 由 AppendHistory 在持有 historyMu 时调用，保证读-改-写串行。
func trimHistory(entries []ScanHistoryEntry, now time.Time) []ScanHistoryEntry {
	cutoff := now.AddDate(-historyRetentionDays, 0, 0)

	// 先按时间裁剪：保留 started_at >= cutoff 的记录。
	// 文件按追加顺序写入（旧→新），从尾部向前找第一帧有效期。
	kept := make([]ScanHistoryEntry, 0, len(entries))
	for i := len(entries) - 1; i >= 0; i-- {
		if !entries[i].StartedAt.Before(cutoff) {
			kept = append(kept, entries[i])
		}
	}
	// 反转回旧→新顺序。
	for i, j := 0, len(kept)-1; i < j; i, j = i+1, j-1 {
		kept[i], kept[j] = kept[j], kept[i]
	}

	// 再按硬上限裁剪。
	if len(kept) > historyMaxEntries {
		// 保留最新的 historyMaxEntries 条，丢弃最旧的。
		kept = kept[len(kept)-historyMaxEntries:]
	}
	return kept
}
