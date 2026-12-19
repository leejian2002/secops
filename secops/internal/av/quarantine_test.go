package av

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestDecideProtectsSystemPaths(t *testing.T) {
	for _, p := range []string{"/bin/ls", "/usr/bin/bash", "/usr/sbin/sshd", "/etc/passwd",
		"/boot/vmlinuz", "/lib/x86_64-linux-gnu/libc.so.6", "/lib64/ld-linux.so.2", "/etc/systemd/system/x.service"} {
		act, note := Decide("delete", p)
		if act != "quarantine" {
			t.Errorf("%s 位于系统关键路径，delete 必须降级为 quarantine，实际 %s", p, act)
		}
		if note == "" {
			t.Errorf("%s 降级时必须给出说明", p)
		}
	}
	if act, _ := Decide("delete", "/tmp/malware.bin"); act != "delete" {
		t.Errorf("普通路径应遵循 delete 配置，实际 %s", act)
	}
	if act, _ := Decide("alert", "/tmp/x"); act != "alert" {
		t.Errorf("alert 配置不应被改写，实际 %s", act)
	}
	if act, _ := Decide("", "/tmp/x"); act != "quarantine" {
		t.Errorf("默认动作必须是 quarantine，实际 %s", act)
	}
}

func TestQuarantineRoundTrip(t *testing.T) {
	// Windows 权限位语义与 Unix 不同：0o000 会被报告为只读掩码，0o640 无法精确还原，
	// 这些断言仅在 Unix 下有效。
	if runtime.GOOS == "windows" {
		t.Skip("Windows 权限位语义不同，跳过精确权限断言")
	}
	dir := t.TempDir()
	q := Quarantine{Dir: dir}
	src := filepath.Join(dir, "evil.bin")
	content := []byte("fake malware payload\n")
	if err := os.WriteFile(src, content, 0o600); err != nil {
		t.Fatal(err)
	}
	// 故意设成非默认权限，验证还原是否精确
	if err := os.Chmod(src, 0o640); err != nil {
		t.Fatal(err)
	}
	mt := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(src, mt, mt); err != nil {
		t.Fatal(err)
	}

	sum, err := FileSHA256(src)
	if err != nil {
		t.Fatal(err)
	}
	f, err := q.Add(Hit{Path: src, Signature: "Test.Simulated", Engine: "unit"}, "quarantine", "单测")
	if err != nil {
		t.Fatal(err)
	}
	if f.ID == "" {
		t.Fatal("缺少隔离 ID")
	}
	if f.SHA256 != sum {
		t.Fatalf("记录的 sha256 不一致: %s vs %s", f.SHA256, sum)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("原始文件应已被移入隔离区")
	}
	// payload 必须是 0000，防止误执行
	payload := filepath.Join(dir, f.ID, "file.bin")
	st, err := os.Stat(payload)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0 {
		t.Fatalf("隔离区 payload 权限应为 0000，实际 %04o", st.Mode().Perm())
	}

	list, err := q.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("List 结果异常: %v %d", err, len(list))
	}

	if _, err := q.Restore(f.ID, false); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) {
		t.Fatal("还原后内容不一致")
	}
	st2, _ := os.Stat(src)
	if st2.Mode().Perm() != 0o640 {
		t.Fatalf("还原后权限应为 0640，实际 %04o", st2.Mode().Perm())
	}
	if st2.ModTime().Unix() != mt.Unix() {
		t.Errorf("还原后 mtime 不一致: %v vs %v", st2.ModTime(), mt)
	}
}

func TestQuarantineRestoreRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	q := Quarantine{Dir: dir}
	src := filepath.Join(dir, "a.bin")
	os.WriteFile(src, []byte("x"), 0o600)
	f, err := q.Add(Hit{Path: src, Signature: "S", Engine: "unit"}, "quarantine", "")
	if err != nil {
		t.Fatal(err)
	}
	// 原位置又被写了一个新文件：无 --force 时必须拒绝覆盖
	if err := os.WriteFile(src, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Restore(f.ID, false); err == nil {
		t.Fatal("目标已存在时应拒绝还原（防止覆盖业务文件）")
	}
	if _, err := q.Restore(f.ID, true); err != nil {
		t.Fatalf("--force 时应允许覆盖: %v", err)
	}
}

func TestSymlinkSkip(t *testing.T) {
	dir := t.TempDir()
	q := Quarantine{Dir: dir}
	target := filepath.Join(dir, "real.bin")
	os.WriteFile(target, []byte("x"), 0o600)
	link := filepath.Join(dir, "link.bin")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("环境不支持符号链接")
	}
	if _, err := q.Add(Hit{Path: link, Signature: "S", Engine: "unit"}, "quarantine", ""); err == nil {
		t.Fatal("符号链接不应被隔离（会误伤目标文件），应报错要求人工确认")
	}
}
