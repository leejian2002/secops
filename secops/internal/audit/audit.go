// Package audit 提供追加写 + 哈希链的审计日志。
//
// 目标：事后可证明"谁在什么时候改了什么、有没有被事后编辑"。
// 每条记录的 hash = SHA256(prev_hash || 规范化 JSON)，任意一条被改动都会导致后续校验失败。
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry 是一条审计记录。
type Entry struct {
	Seq    int64          `json:"seq"`
	TS     string         `json:"ts"`
	Actor  string         `json:"actor"`
	Action string         `json:"action"`
	Target string         `json:"target"`
	Result string         `json:"result"`
	Detail map[string]any `json:"detail,omitempty"`
	Prev   string         `json:"prev"`
	Hash   string         `json:"hash"`
}

// Log 是审计日志句柄。
//
// mu 串行化并发写入：管理 API、扫描调度器与后台任务会同时写同一条链，
// 不加锁时 seq/lastHash 会互相覆盖，导致链本身自相矛盾。
type Log struct {
	mu       sync.Mutex
	path     string
	seq      int64
	lastHash string
}

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Open 打开（或创建）审计日志，并从最后一行恢复 seq/lastHash。
//
// 只读文件尾部 1 MiB，避免 180 天日志把内存吃满。
func Open(path string) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	l := &Log{path: path, lastHash: genesis}

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return l, nil
		}
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	if size == 0 {
		return l, nil
	}
	const tail = 1 << 20
	off := int64(0)
	if size > tail {
		off = size - tail
	}
	buf := make([]byte, size-off)
	if _, err := f.ReadAt(buf, off); err != nil && err.Error() != "EOF" {
		return nil, err
	}
	lines := splitLines(buf)
	// 取最后一条非空行
	for i := len(lines) - 1; i >= 0; i-- {
		line := trimSpace(lines[i])
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("审计日志尾部损坏（最后一条无法解析）: %w", err)
		}
		l.seq = e.Seq
		l.lastHash = e.Hash
		break
	}
	return l, nil
}

func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i < len(b); i++ {
		if b[i] == '\n' {
			out = append(out, b[start:i])
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\r' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\r' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	return b
}

// Append 追加一条记录并返回写入后的内容（含 hash）。
func (l *Log) Append(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e.Seq = l.seq
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	e.Prev = l.lastHash
	h, err := computeHash(e)
	if err != nil {
		return e, err
	}
	e.Hash = h

	b, err := json.Marshal(e)
	if err != nil {
		return e, err
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return e, err
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return e, err
	}
	if err := f.Sync(); err != nil {
		return e, err
	}
	l.lastHash = h
	return e, nil
}

func computeHash(e Entry) (string, error) {
	// 用固定字段顺序的结构做规范化（Go 的 json 按结构体字段顺序输出，稳定）
	norm := struct {
		Seq    int64          `json:"seq"`
		TS     string         `json:"ts"`
		Actor  string         `json:"actor"`
		Action string         `json:"action"`
		Target string         `json:"target"`
		Result string         `json:"result"`
		Detail map[string]any `json:"detail,omitempty"`
		Prev   string         `json:"prev"`
	}{e.Seq, e.TS, e.Actor, e.Action, e.Target, e.Result, e.Detail, e.Prev}
	b, err := json.Marshal(norm)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(e.Prev + "|" + string(b)))
	return hex.EncodeToString(sum[:]), nil
}

// Verify 全量校验哈希链，返回有效条数。任何篡改都会返回错误。
func Verify(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 256*1024), 16*1024*1024)
	prev := genesis
	var n int64
	lineNo := 0
	for sc.Scan() {
		line := sc.Text()
		lineNo++
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return int(n), fmt.Errorf("第 %d 行不是合法 JSON: %w", lineNo, err)
		}
		n++
		if e.Seq != n {
			return int(n) - 1, fmt.Errorf("第 %d 行 seq 断裂: 期望 %d 实际 %d", lineNo, n, e.Seq)
		}
		if e.Prev != prev {
			return int(n) - 1, fmt.Errorf("第 %d 行 prev 不匹配（说明前一条被改动或缺失）", lineNo)
		}
		h, err := computeHash(e)
		if err != nil {
			return int(n) - 1, err
		}
		if h != e.Hash {
			return int(n) - 1, fmt.Errorf("第 %d 行内容与 hash 不符（已被篡改）", lineNo)
		}
		prev = e.Hash
	}
	if err := sc.Err(); err != nil {
		return int(n), err
	}
	return int(n), nil
}
