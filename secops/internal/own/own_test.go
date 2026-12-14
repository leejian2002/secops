package own

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if err := WriteFileAtomic(path, []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("原子写入失败: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "hello\n" {
		t.Fatalf("内容不对: %q", b)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("权限应为 0600，实际 %o", perm)
		}
	}
	// 目录里不应残留临时文件。
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 {
		t.Fatalf("目录应只剩目标文件，实际 %d 个", len(ents))
	}
}

func TestWriteFileAtomicReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if err := WriteFileAtomic(path, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, []byte("bb"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "bb" {
		t.Fatalf("覆盖写入结果不对: %q", b)
	}
}

func TestChownToDirOwnerSameOwner(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 文件与目录属主一致：应成功或无属主概念（非 Linux）。
	if err := ChownToDirOwner(path); err != nil {
		t.Fatalf("属主一致时不应失败: %v", err)
	}
}

func TestOwnerOfCurrentDir(t *testing.T) {
	dir := t.TempDir()
	uid, gid, err := Owner(dir)
	if err != nil {
		t.Fatalf("读取目录属主失败: %v", err)
	}
	if runtime.GOOS == "linux" {
		if uid < 0 || gid < 0 {
			t.Fatalf("Linux 下应能拿到属主，实际 %d:%d", uid, gid)
		}
	}
}
