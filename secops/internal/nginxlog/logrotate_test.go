package nginxlog

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestEnsureLogFile 覆盖"日志文件必须在启用 fail2ban 之前就存在"：
// 建得出、重复调用不改内容、目录不存在时给明确错误。
func TestEnsureLogFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secops-trap.log")

	created, err := ensureLogFile(path)
	if err != nil || !created {
		t.Fatalf("应新建日志文件: created=%v err=%v", created, err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows 上 os.OpenFile 的 0640 会被忽略（只按只读位映射），只在类 Unix 上断言。
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o640 {
		t.Errorf("权限应为 0640（root 可读写、组可读），实际 %o", st.Mode().Perm())
	}

	if err := os.WriteFile(path, []byte("hit\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	created, err = ensureLogFile(path)
	if err != nil || created {
		t.Fatalf("重复调用不应重建: created=%v err=%v", created, err)
	}
	if b, _ := os.ReadFile(path); string(b) != "hit\n" {
		t.Errorf("重复部署不能截断已有日志: %q", b)
	}

	if _, err := ensureLogFile(filepath.Join(dir, "no-such-dir", "x.log")); err == nil {
		t.Error("目录不存在时应报错（不能假装建好了）")
	}
}

// TestEnsureLogrotate 覆盖 logrotate 片段的幂等写入与内容要点。
func TestEnsureLogrotate(t *testing.T) {
	dir := t.TempDir()
	state, file, err := ensureLogrotate(dir, DefaultLogPath, DefaultTrapLogPath)
	if err != nil || state != "created" {
		t.Fatalf("应新建 logrotate 片段: state=%q err=%v", state, err)
	}
	body, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, want := range []string{DefaultLogPath, DefaultTrapLogPath, "kill -USR1", "postrotate", "endscript"} {
		if !strings.Contains(text, want) {
			t.Errorf("logrotate 内容缺少 %q:\n%s", want, text)
		}
	}

	state, _, err = ensureLogrotate(dir, DefaultLogPath, DefaultTrapLogPath)
	if err != nil || state != "none" {
		t.Fatalf("重复写入应为 none: state=%q err=%v", state, err)
	}

	state, _, err = ensureLogrotate(dir, "/var/log/nginx/other.log", DefaultTrapLogPath)
	if err != nil || state != "updated" {
		t.Fatalf("路径变了应更新: state=%q err=%v", state, err)
	}

	state, _, err = ensureLogrotate("-", DefaultLogPath, DefaultTrapLogPath)
	if err != nil || state != "skipped" {
		t.Fatalf("置 - 应跳过: state=%q err=%v", state, err)
	}
}
