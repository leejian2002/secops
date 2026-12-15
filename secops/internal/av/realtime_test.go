// realtime_test.go 覆盖实时监控运行期改造的关键点：
//   - 监控目录校验必须给出"哪一个目录、什么原因"（不存在 / 不是目录 / 不可读 / 相对路径）；
//   - supervisor 在"关闭 / 目录不可用 / 依赖缺失"之间切换时，状态与最近错误要跟着变，
//     并且不启动子进程（真正的 inotifywait 启停由 dev-122 真机验证）。
package av

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"secops/internal/audit"
	"secops/internal/config"
)

// TestInotifyExitMessage 确认 inotifywait 的真实失败原因不会丢：
// 真机常见的是 watch 配额用尽（装过 LMD 的机器上尤其明显）。
func TestInotifyExitMessage(t *testing.T) {
	msg := inotifyExitMessage(errors.New("exit status 1"),
		"Failed to watch /home; upper limit on inotify watches reached!\nPlease increase the amount of inotify watches allowed per user via `/proc/sys/fs/inotify/max_user_watches'.")
	if !strings.Contains(msg, "Failed to watch /home") {
		t.Fatalf("应保留 inotifywait stderr 原文: %q", msg)
	}
	if !strings.Contains(msg, "max_user_watches") {
		t.Fatalf("配额用尽时应给调大 max_user_watches 的引导: %q", msg)
	}
	if got := inotifyExitMessage(nil, ""); got != "inotifywait 已退出" {
		t.Fatalf("无 stderr 时用简短文案: %q", got)
	}
	if got := inotifyExitMessage(errors.New("signal: killed"), ""); strings.Contains(got, "killed") {
		t.Fatalf("主动停止不应报成错误: %q", got)
	}
}

// realtimeTestEnv 造一个隔离的配置/数据目录，避免动到本机 /var/lib/secops。
func realtimeTestEnv(t *testing.T) (*config.Config, config.Paths, *audit.Log) {
	t.Helper()
	cfg := config.Default()
	cfg.Rebase(t.TempDir())
	p := cfg.Paths()
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	lg, err := audit.Open(p.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, p, lg
}

func hasReason(problems []string, want string) bool {
	for _, p := range problems {
		if strings.Contains(p, want) {
			return true
		}
	}
	return false
}

// TestValidateRealtimeDirs 逐项覆盖管理台保存目录时会遇到的失败原因。
func TestValidateRealtimeDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("目录校验按 Linux 绝对路径语义实现，Windows 上跳过")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")

	if problems := ValidateRealtimeDirs([]string{dir}); len(problems) != 0 {
		t.Fatalf("可用目录不应报问题: %v", problems)
	}
	problems := ValidateRealtimeDirs([]string{missing, file, "relative/path"})
	if !hasReason(problems, missing+" 不存在") {
		t.Fatalf("应指出目录不存在: %v", problems)
	}
	if !hasReason(problems, file+" 不是目录") {
		t.Fatalf("应指出不是目录: %v", problems)
	}
	if !hasReason(problems, "不是绝对路径") {
		t.Fatalf("应指出相对路径: %v", problems)
	}

	// 不可读目录：root 能读一切，chmod 0000 在 root 下不会生效，跳过。
	if os.Geteuid() != 0 {
		locked := filepath.Join(dir, "locked")
		if err := os.MkdirAll(locked, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(locked, 0o700)
		if problems := ValidateRealtimeDirs([]string{locked}); !hasReason(problems, "不可读") {
			t.Fatalf("应指出目录不可读: %v", problems)
		}
	}
}

// TestRealtimeSupervisorStates 按"关闭 → 目录不可用 → 无目录 → 依赖缺失 → 关闭"
// 走一遍 reconcile，断言状态文案；全程不启动 inotifywait 子进程。
func TestRealtimeSupervisorStates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("inotify 与 Linux 路径语义，Windows 上跳过")
	}
	cfg, p, lg := realtimeTestEnv(t)
	watch := filepath.Join(cfg.Root, "watch")
	if err := os.MkdirAll(watch, 0o755); err != nil {
		t.Fatal(err)
	}
	sup := &realtimeSupervisor{cfg: cfg, p: p, lg: lg}

	// 1) 关闭：说明只跑定时扫描。
	cfg.AV.RealtimeEnabled = false
	sup.reconcile()
	st := RealtimeSnapshot(cfg)
	if st.Enabled || st.Running {
		t.Fatalf("关闭时不应启用/运行: %+v", st)
	}
	if !strings.Contains(st.Message, "未启用") || !strings.Contains(st.Message, "定时全盘/增量") {
		t.Fatalf("关闭时文案应说明只跑定时扫描: %q", st.Message)
	}

	// 2) 目录不存在：报具体目录，不启动子进程。
	missing := filepath.Join(watch, "missing")
	cfg.AV.RealtimeEnabled = true
	cfg.AV.RealtimeDirs = []string{missing}
	sup.reconcile()
	st = RealtimeSnapshot(cfg)
	if !st.Enabled || st.Running || sup.child != nil {
		t.Fatalf("目录不可用时不应启动子进程: %+v", st)
	}
	if !strings.Contains(st.Message, missing) || !strings.Contains(st.Message, "不存在") {
		t.Fatalf("应指出哪个目录不存在: %q", st.Message)
	}

	// 3) 没有任何可监控目录（回退链也为空）。
	cfg.AV.RealtimeDirs = nil
	cfg.AV.IncrementalRoots, cfg.AV.FullScanRoots, cfg.AV.ScanRoots = nil, nil, nil
	sup.reconcile()
	st = RealtimeSnapshot(cfg)
	if !strings.Contains(st.Message, "没有可监控目录") {
		t.Fatalf("没有目录时应给出明确原因: %q", st.Message)
	}

	// 4) 依赖缺失：把 PATH 指到空目录，保证测试机装了 inotify-tools 也走这条分支。
	empty := t.TempDir()
	t.Setenv("PATH", empty)
	cfg.AV.RealtimeDirs = []string{watch}
	sup.reconcile()
	st = RealtimeSnapshot(cfg)
	if !st.Enabled || st.Available || st.Running || sup.child != nil {
		t.Fatalf("缺依赖时不应运行: %+v", st)
	}
	if !strings.Contains(st.LastError, "inotify-tools") || !strings.Contains(st.Message, "apt install") {
		t.Fatalf("缺依赖时应给安装引导: %q", st.Message)
	}

	// 5) 关闭：子进程句柄为空，状态回到"未启用"。
	cfg.AV.RealtimeEnabled = false
	sup.reconcile()
	st = RealtimeSnapshot(cfg)
	if st.Enabled || st.Running || sup.child != nil {
		t.Fatalf("关闭后不应残留子进程: %+v", st)
	}
}
