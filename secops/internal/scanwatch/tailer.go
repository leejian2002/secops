package scanwatch

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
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

	// readGzip 打开后，PollRotated 会顺带读取 <log>.N.gz（logrotate 压缩的历史段）。
	readGzip bool
	rotMarks map[string]rotMark
	rotTried bool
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

// FileSize 返回上次 Poll 看到的文件大小（0 = 文件不存在或还没读到）。
func (t *Tailer) FileSize() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.prev == nil {
		return 0
	}
	return t.prev.Size()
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

// EnableGzip 打开"顺带读取已轮转压缩日志"的能力。
func (t *Tailer) EnableGzip(on bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.readGzip = on
}

// rotMark 记录一个 .gz 已被读过的版本（大小 + mtime），用来避免重复消费。
//
// 不用 offset：gzip 流不能随机 seek，"读到第几字节"得自己解压才知道；
// 轮转文件一旦生成就不再变化，用大小+mtime 判断"同一个文件"既便宜又准确。
type rotMark struct {
	Size int64 `json:"size"`
	Mod  int64 `json:"mtime"`
}

type rotState struct {
	Files map[string]rotMark `json:"files"`
}

func (t *Tailer) rotStatePath() string {
	if t.statePath == "" {
		return ""
	}
	return t.statePath + ".rotated.json"
}

func (t *Tailer) loadRotMarks() {
	if t.rotTried {
		return
	}
	t.rotTried = true
	t.rotMarks = map[string]rotMark{}
	p := t.rotStatePath()
	if p == "" {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var st rotState
	if json.Unmarshal(b, &st) == nil && st.Files != nil {
		t.rotMarks = st.Files
	}
}

func (t *Tailer) saveRotMarks() {
	p := t.rotStatePath()
	if p == "" {
		return
	}
	b, err := json.Marshal(rotState{Files: t.rotMarks})
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, p)
	}
}

// PollRotated 读取尚未消费过的 <log>.N.gz，返回其中的完整行。
//
// 只在 logrotate 会压缩历史段时才需要（access.log → access.log.1 → access.log.2.gz）。
// 每轮最多消费 3 个文件、每个文件最多解压 8 MiB，避免压缩炸弹或积压文件把
// 轮询卡住；没读完的文件不会标记为已处理，下一轮会重来。
func (t *Tailer) PollRotated() ([]string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.readGzip {
		return nil, nil
	}
	t.loadRotMarks()

	dir, base := filepath.Dir(t.path), filepath.Base(t.path)
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var cands []string
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".gz") || !strings.HasPrefix(name, base+".") {
			continue
		}
		// 只认 <base>.N.gz / <base>.N.gz.1 这类"轮转产物"，跳过无关压缩文件。
		rest := strings.TrimPrefix(name, base+".")
		if rest == "" || rest[0] < '0' || rest[0] > '9' {
			continue
		}
		cands = append(cands, filepath.Join(dir, name))
	}
	if len(cands) == 0 {
		return nil, nil
	}
	// 名字排序近似时间顺序（.1.gz → .2.gz）；rotated 文件名里序号越大越旧。
	sort.Strings(cands)

	var out []string
	consumed := 0
	for _, p := range cands {
		if consumed >= 3 {
			break
		}
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		mark := rotMark{Size: fi.Size(), Mod: fi.ModTime().Unix()}
		if t.rotMarks[p] == mark {
			continue
		}
		lines, err := readGzipLines(p)
		if err != nil {
			// 半写/损坏：不标记，下一轮重试；不把错误当致命，主日志仍在跟踪。
			continue
		}
		t.rotMarks[p] = mark
		out = append(out, lines...)
		consumed++
	}
	if consumed > 0 {
		t.saveRotMarks()
	}
	return out, nil
}

func readGzipLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(io.LimitReader(f, 64<<20))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	sc := bufio.NewScanner(io.LimitReader(zr, 8<<20))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var out []string
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
