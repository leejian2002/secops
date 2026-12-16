package nginxlog

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWriteAndRestoreChanges 覆盖"改前备份 + 失败回滚"这套机制本身：
// 改过的写回原文、新建的删掉、删掉的恢复，备份留在同目录且是点文件。
func TestWriteAndRestoreChanges(t *testing.T) {
	dir := t.TempDir()
	modified := filepath.Join(dir, "site.conf")
	created := filepath.Join(dir, "secops-access-log.conf")
	removed := filepath.Join(dir, "gone.conf")
	for p, body := range map[string]string{modified: "old\n", removed: "bye\n"} {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	changes := []fileChange{
		{Path: modified, Old: []byte("old\n"), New: []byte("new\n"), Existed: true},
		{Path: created, New: []byte("hi\n")},
		{Path: removed, Old: []byte("bye\n"), Existed: true, Delete: true},
	}
	backups, err := writeChanges(changes)
	if err != nil {
		t.Fatalf("落盘失败: %v", err)
	}
	if len(backups) != 2 {
		t.Fatalf("两个已存在文件应各留一份备份，实际 %v", backups)
	}
	for _, b := range backups {
		if filepath.Base(b)[0] != '.' {
			t.Fatalf("备份应是点文件（避免被 nginx include）: %s", b)
		}
	}
	if b, err := os.ReadFile(modified); err != nil || string(b) != "new\n" {
		t.Fatalf("改动未落盘: %q %v", b, err)
	}
	if _, err := os.Stat(removed); !os.IsNotExist(err) {
		t.Fatalf("应删除 %s: %v", removed, err)
	}

	restoreChanges(changes)
	if b, err := os.ReadFile(modified); err != nil || string(b) != "old\n" {
		t.Fatalf("回滚未还原原文: %q %v", b, err)
	}
	if _, err := os.Stat(created); !os.IsNotExist(err) {
		t.Fatalf("回滚应删掉新建文件 %s: %v", created, err)
	}
	if b, err := os.ReadFile(removed); err != nil || string(b) != "bye\n" {
		t.Fatalf("回滚应恢复被删文件: %q %v", b, err)
	}
}
