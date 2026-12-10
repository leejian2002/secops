// Package audit 提供追加写 + 哈希链的审计日志。
//
// 目标：事后可证明"谁在什么时候改了什么、有没有被事后编辑"。
// 每条记录的 hash = SHA256(prev_hash || 规范化 JSON)，任意一条被改动都会导致后续校验失败。
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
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
// 只读文件尾部（默认 1 MiB，按需扩大），避免 180 天日志把内存吃满。
func Open(path string) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	l := &Log{path: path, lastHash: genesis}
	if err := l.refresh(); err != nil {
		return nil, err
	}
	return l, nil
}

// maxTailRead 是恢复 seq/lastHash 时允许读取的最大尾部窗口。
//
// 单条审计记录曾经因为没有截断扫描器输出而达到 21 MB；固定 1 MiB 窗口会把
// 一条完整记录截成半截 JSON，导致守护进程重启时 Open 失败、无法执行 Boot 自愈。
// 这里按需扩大窗口，同时保留上限避免异常日志把内存吃光。
const maxTailRead = 32 << 20

func (l *Log) refresh() error {
	f, err := os.Open(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			l.seq = 0
			l.lastHash = genesis
			return nil
		}
		return err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return err
	}
	e, ok, err := readLastEntry(f, st.Size())
	if err != nil {
		return fmt.Errorf("审计日志尾部损坏（最后一条无法解析）: %w", err)
	}
	if ok {
		l.seq = e.Seq
		l.lastHash = e.Hash
	}
	return nil
}

// readLastEntry 从文件尾部读取最后一条完整记录。
//
// off > 0 时窗口的第一段可能从某条记录中间开始，必须跳过；如果窗口里连一个
// 换行都没有（最后一条记录本身比窗口还大），则扩大窗口重试。
func readLastEntry(f *os.File, size int64) (Entry, bool, error) {
	if size == 0 {
		return Entry{}, false, nil
	}
	win := int64(1 << 20)
	for {
		if win > size {
			win = size
		}
		off := size - win
		buf := make([]byte, win)
		if _, err := f.ReadAt(buf, off); err != nil && err != io.EOF {
			return Entry{}, false, err
		}
		start := 0
		if off > 0 {
			i := bytes.IndexByte(buf, '\n')
			if i < 0 {
				if win >= maxTailRead {
					return Entry{}, false, fmt.Errorf("最后一条记录超过 %d 字节，无法读取", maxTailRead)
				}
				win *= 2
				continue
			}
			start = i + 1
		}
		lines := splitLines(buf[start:])
		for i := len(lines) - 1; i >= 0; i-- {
			line := trimSpace(lines[i])
			if len(line) == 0 {
				continue
			}
			var e Entry
			if err := json.Unmarshal(line, &e); err != nil {
				return Entry{}, false, err
			}
			return e, true, nil
		}
		if off == 0 {
			return Entry{}, false, nil
		}
		if win >= maxTailRead {
			return Entry{}, false, fmt.Errorf("找不到完整记录（已读取 %d 字节）", maxTailRead)
		}
		win *= 2
	}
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
//
// 锁顺序：进程内 mu → 跨进程锁文件 → 重新读取尾部 seq/lastHash → 写入。
// 只加进程内锁不够：CLI（fw apply/confirm）与 secopsd 是两个进程，
// 各自从打开时的 seq 递增，会写出重复 seq 并让哈希链断裂。
func (l *Log) Append(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, err := lockFile(l.path + ".lock")
	if err != nil {
		return e, err
	}
	defer unlock()
	if err := l.refresh(); err != nil {
		return e, err
	}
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

// lockFile 是跨进程互斥锁（O_EXCL 锁文件，不依赖平台 flock）。
// 持锁时间只有"读尾部 + 写一行 + fsync"，正常远小于 1 秒。
func lockFile(path string) (func(), error) {
	for i := 0; i < 100; i++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			f.Close()
			return func() { _ = os.Remove(path) }, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		// 陈旧锁：崩溃进程留下的锁文件，超过 30s 视为残留
		if st, serr := os.Stat(path); serr == nil && time.Since(st.ModTime()) > 30*time.Second {
			_ = os.Remove(path)
			continue
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nil, fmt.Errorf("获取审计锁超时（%s）", path)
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
