package fw

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSnapshotIDUniqueWithinSameSecond(t *testing.T) {
	now := time.Date(2026, 12, 10, 4, 13, 53, 0, time.UTC)
	a, b := snapshotID(now), snapshotID(now)
	if a == b {
		t.Fatalf("同一秒内两次快照 ID 不能相同: %q", a)
	}
	if !strings.HasPrefix(a, "20261210T041353Z-") {
		t.Fatalf("快照 ID 应保留时间前缀: %q", a)
	}
	if strings.ContainsAny(a, `/\`) {
		t.Fatalf("快照 ID 不能包含路径分隔符: %q", a)
	}
}

func TestSnapshotTable(t *testing.T) {
	dir := t.TempDir()
	id := "20261209T000000Z"
	if err := os.MkdirAll(filepath.Join(dir, id), 0o750); err != nil {
		t.Fatal(err)
	}
	meta := `{"id":"` + id + `","table":"secops_custom","existed":false}`
	if err := os.WriteFile(filepath.Join(dir, id, "meta.json"), []byte(meta), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := SnapshotTable(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if got != "secops_custom" {
		t.Fatalf("应读取快照表名 secops_custom，实际 %q", got)
	}
	if _, err := SnapshotTable(dir, "missing"); err == nil {
		t.Fatal("不存在的快照应报错")
	}
}
