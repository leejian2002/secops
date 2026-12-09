package fw

import (
	"os"
	"path/filepath"
	"testing"
)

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
