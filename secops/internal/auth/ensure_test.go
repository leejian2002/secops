package auth

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"secops/internal/own"
)

func TestEnsureUsersFileMissingDir(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "web", "users.json")
	// 尚未初始化，目录不存在：非 root 必须给出可执行的建目录命令。
	if _, err := EnsureUsersFile(path, 1000, 1000, func(string, int, int) error { return nil }); err == nil {
		t.Fatal("非 root 且账号目录不存在时应当报错（/setup 必然失败）")
	} else if !strings.Contains(err.Error(), "install -d") {
		t.Fatalf("提示应包含可直接执行的命令: %v", err)
	}
}

func TestEnsureUsersFileMissingFileDirWritable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	uid, gid := currentIDs()
	if _, err := EnsureUsersFile(path, uid, gid, func(string, int, int) error { return nil }); err != nil {
		t.Fatalf("未初始化且目录可写时应允许启动: %v", err)
	}
}

func TestEnsureUsersFileNonRootOwnerMismatch(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("属主语义只在 Linux 上成立")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	uid, gid := currentIDs()
	other := uid + 1
	_, err := EnsureUsersFile(path, other, gid, func(string, int, int) error { return nil })
	if err == nil {
		t.Fatal("非 root 且属主不是自己时必须报错退出")
	}
	for _, want := range []string{"chown", "chmod 600", path} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("修复提示缺少 %q: %v", want, err)
		}
	}
}

func TestEnsureUsersFileNonRootFixesMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	uid, gid := currentIDs()
	if _, err := EnsureUsersFile(path, uid, gid, func(string, int, int) error { return nil }); err != nil {
		t.Fatalf("属主正确时不应报错: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("属主正确时应把权限收回 0600，实际 %o", perm)
		}
	}
}

// TestEnsureUsersFileRootCorrectsOwner 覆盖 root 场景：文件属主跟随目录，
// 并把 0644 收回 0600。测试机本身是 root 时临时目录也属主 root，
// 会走"目录也是 root 只能提示"分支，因此跳过。
func TestEnsureUsersFileRootCorrectsOwner(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("属主语义只在 Linux 上成立")
	}
	if os.Geteuid() == 0 {
		t.Skip("以 root 跑测试时临时目录也属主 root，无法构造正常目录属主")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	duid, dgid, err := own.Owner(dir)
	if err != nil {
		t.Skip("当前平台没有属主概念")
	}
	var gotUID, gotGID int
	note, err := EnsureUsersFile(path, 0, 0, func(_ string, uid, gid int) error {
		gotUID, gotGID = uid, gid
		return os.Chown(path, uid, gid)
	})
	if err != nil {
		t.Fatalf("root 能纠正时不应报错: %v", err)
	}
	if gotUID != duid || gotGID != dgid {
		t.Fatalf("chown 目标应为目录属主 %d:%d，实际 %d:%d", duid, dgid, gotUID, gotGID)
	}
	if !strings.Contains(note, "已纠正") {
		t.Fatalf("纠正后应回一行说明: %q", note)
	}
	fi, _ := os.Stat(path)
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("权限应为 0600，实际 %o", perm)
	}
}

// TestEnsureUsersFileRootChownFails 覆盖"有权但纠正失败"的情况：必须给出可执行命令。
func TestEnsureUsersFileRootChownFails(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("属主语义只在 Linux 上成立")
	}
	if os.Geteuid() == 0 {
		t.Skip("以 root 跑测试时临时目录也属主 root，无法构造属主不一致")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := EnsureUsersFile(path, 0, 0, func(string, int, int) error {
		return fmt.Errorf("operation not permitted")
	})
	if err == nil || !strings.Contains(err.Error(), "sudo chown") {
		t.Fatalf("纠正失败时应给出手工命令: %v", err)
	}
}

// TestStoreSaveMode 确认账号文件落盘权限保持 0600（属主由 own 跟随目录）。
func TestStoreSaveMode(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(filepath.Join(dir, "web", "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateFirst("admin", "correct horse battery"); err != nil {
		t.Fatalf("创建首账号失败: %v", err)
	}
	fi, err := os.Stat(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("账号文件权限应为 0600，实际 %o", perm)
		}
	}
	if !s.HasUsers() {
		t.Fatal("落盘后应能读回账号")
	}
}

func currentIDs() (int, int) {
	return os.Geteuid(), os.Getegid()
}
