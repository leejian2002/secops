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
