package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChainVerifyAndTamper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	lg, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := lg.Append(Entry{Actor: "test", Action: "fw.apply", Target: "inet/secops", Result: "ok",
			Detail: map[string]any{"i": i}}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := Verify(path)
	if err != nil {
		t.Fatalf("刚写完就校验失败: %v", err)
	}
	if n != 3 {
		t.Fatalf("期望 3 条，得到 %d", n)
	}

	// 篡改第 2 条的 actor，链必须断
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	lines[1] = strings.Replace(lines[1], `"actor":"test"`, `"actor":"attacker"`, 1)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(path); err == nil {
		t.Fatal("篡改后仍校验通过，哈希链失效")
	}
}

func TestAppendAfterReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	lg, _ := Open(path)
	lg.Append(Entry{Actor: "a", Action: "x", Result: "ok"})

	// 重新打开应能从尾部恢复 seq，并继续接链
	lg2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lg2.Append(Entry{Actor: "b", Action: "y", Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	n, err := Verify(path)
	if err != nil {
		t.Fatalf("重开后追加导致链断裂: %v", err)
	}
	if n != 2 {
		t.Fatalf("期望 2 条，得到 %d", n)
	}
}

// TestOpenRecoversLargeLastEntry 覆盖"最后一条审计记录大于默认尾部窗口"的场景。
// 曾经 av.scan 把整段 clamscan 输出写进 detail，单条达到 21 MB，导致重启后
// Open 只读到半截 JSON 而失败，secopsd 无法启动、Boot 自愈无法恢复规则。
func TestOpenRecoversLargeLastEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	lg, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("x", (1<<20)+300)
	if _, err := lg.Append(Entry{Actor: "scheduler", Action: "av.scan", Result: "error",
		Detail: map[string]any{"errors": []string{big}}}); err != nil {
		t.Fatal(err)
	}
	lg2, err := Open(path)
	if err != nil {
		t.Fatalf("超大记录后重新打开失败: %v", err)
	}
	if _, err := lg2.Append(Entry{Actor: "b", Action: "y", Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	n, err := Verify(path)
	if err != nil {
		t.Fatalf("链校验失败: %v", err)
	}
	if n != 2 {
		t.Fatalf("期望 2 条，得到 %d", n)
	}
}

// TestConcurrentAppendAcrossHandles 模拟 CLI 与 secopsd 两个进程同时写审计：
// 两个句柄各自打开后交替追加，跨进程锁必须让 seq/hash 链保持连续。
func TestConcurrentAppendAcrossHandles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := a.Append(Entry{Actor: "cli", Action: "fw.apply", Result: "ok"}); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Append(Entry{Actor: "secopsd", Action: "reconcile.drift", Result: "warn"}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := Verify(path)
	if err != nil {
		t.Fatalf("并发写入破坏哈希链: %v", err)
	}
	if n != 10 {
		t.Fatalf("期望 10 条，得到 %d", n)
	}
}
