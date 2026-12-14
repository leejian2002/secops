package scanwatch

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Tailer 按 offset 增量读取日志，并把 offset 持久化到状态文件。
//
// 日志轮转处理：
//   - truncate（copytruncate 场景）：文件变小 → 从头读；
//   - rename + 新建：inode 变化（os.SameFile 判定）→ 从头读。
//
// 只读取新增的完整行，末尾不完整的半行留到下一轮再拼接。
type Tailer struct {
	mu        sync.Mutex
	path      string
	statePath string
	offset    int64
	partial   []byte
	prev      os.FileInfo
	maxRead   int64
}

type tailState struct {
	Path      string `json:"path"`
	Offset    int64  `json:"offset"`
	UpdatedAt string `json:"updated_at"`
}

// NewTailer 创建增量读取器。statePath 为空表示不持久化。
func NewTailer(path, statePath string) *Tailer {
	t := &Tailer{path: path, statePath: statePath, maxRead: 8 << 20}
	if statePath != "" {
		if b, err := os.ReadFile(statePath); err == nil {
			var st tailState
			if json.Unmarshal(b, &st) == nil && st.Path == path {
				t.offset = st.Offset
			}
		}
	}
	if fi, err := os.Stat(path); err == nil {
		t.prev = fi
	}
	return t
}

// Offset 返回当前已读位置。
func (t *Tailer) Offset() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.offset
}

// Poll 读取新增内容里的完整行；没有新行时返回 nil。
func (t *Tailer) Poll() ([]string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	f, err := os.Open(t.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() < t.offset {
		t.offset, t.partial = 0, nil
	}
	if t.prev != nil && !os.SameFile(t.prev, fi) {
		t.offset, t.partial = 0, nil
	}
	t.prev = fi
	if t.offset >= fi.Size() {
		return nil, nil
	}
	toRead := fi.Size() - t.offset
	if toRead > t.maxRead {
		toRead = t.maxRead
	}
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return nil, err
	}
	buf := make([]byte, toRead)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return nil, err
	}
	buf = buf[:n]
	t.offset += int64(n)

	lines := strings.Split(string(append(t.partial, buf...)), "\n")
	t.partial = []byte(lines[len(lines)-1])
	if len(t.partial) > 64<<10 {
		// 异常超长行（无换行）直接丢弃，避免内存被单行拖满
		t.partial = nil
	}
	lines = lines[:len(lines)-1]

	var out []string
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	t.save()
	return out, nil
}

func (t *Tailer) save() {
	if t.statePath == "" {
		return
	}
	b, err := json.Marshal(tailState{
		Path:      t.path,
		Offset:    t.offset,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(t.statePath), 0o755)
	tmp := t.statePath + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, t.statePath)
	}
}
