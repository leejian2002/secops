package f2b

// diagnose_test.go 覆盖"回放失败要有可读中文原因与照做步骤"：
// 问题 1（nginx 日志不存在）与问题 2（上游 filter 在本机不存在）都必须落到具象提示上。

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// slashPath 把临时目录转成带 / 的绝对路径：日志路径校验按 Linux 斜杠语义，
// 同时保证 isNginxLog 能认出 /nginx/ 片段（Windows 上 t.TempDir 用的是反斜杠）。
func slashPath(p string) string {
	return strings.ReplaceAll(filepath.ToSlash(p), "\\", "/")
}

func TestDiagnoseMissingNginxLogGivesSnippet(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte("http {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := nginxConfDir
	nginxConfDir = dir
	defer func() { nginxConfDir = old }()

	p := Templates()["nginx-secops-scan"]
	p.LogPath = slashPath(filepath.Join(t.TempDir(), "nginx", "access.secops.log"))
	prob := DiagnoseDryRun(p, filepath.Join(dir, "filter.d", "nginx-secops-scan.conf"), DryRunResult{}, os.ErrNotExist)
	if prob == nil || prob.Code != "log_missing" {
		t.Fatalf("应判定为日志缺失，实际 %+v", prob)
	}
	if !strings.Contains(prob.Reason, "不存在") || strings.Contains(prob.Reason, "no such file") {
		t.Errorf("原因应是中文说明而不是原始报错：%q", prob.Reason)
	}
	if !strings.Contains(prob.Snippet, "log_format secops") || !strings.Contains(prob.Snippet, "access.secops.log") {
		t.Errorf("应给出可直接复制的 nginx 片段：\n%s", prob.Snippet)
	}
	steps := strings.Join(prob.Steps, "\n")
	for _, want := range []string{"nginx -t", "reload nginx", "改日志"} {
		if !strings.Contains(steps, want) {
			t.Errorf("步骤缺少 %q：\n%s", want, steps)
		}
	}
	if text := prob.Text(); !strings.Contains(text, "可复制的配置") {
		t.Errorf("Text() 应包含片段：%s", text)
	}
}

func TestDiagnoseMissingNginxExplainsNoNginx(t *testing.T) {
	old := nginxConfDir
	nginxConfDir = filepath.Join(t.TempDir(), "no-nginx-here")
	defer func() { nginxConfDir = old }()

	p := Templates()["nginx-secops-trap"]
	prob := DiagnoseDryRun(p, "", DryRunResult{}, os.ErrNotExist)
	if prob == nil || prob.Code != "log_missing" {
		t.Fatalf("应判定为日志缺失，实际 %+v", prob)
	}
	if !strings.Contains(prob.Reason, "没有安装 nginx") {
		t.Errorf("没装 nginx 时应说明模板不适用：%q", prob.Reason)
	}
	if !strings.Contains(strings.Join(prob.Steps, "\n"), "删除") {
		t.Errorf("应给出可行动作（删除/改日志）：%v", prob.Steps)
	}
}

func TestDiagnoseMissingFilterExplainsUpstream(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	if err := os.WriteFile(logPath, []byte(`203.0.113.9 - - [14/Dec/2026:10:00:00 +0800] "POST /wp-login.php HTTP/1.1" 200 1`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := Templates()["wordpress-auth"]
	p.LogPath = slashPath(logPath)
	filterPath := filepath.Join(dir, "filter.d", "wordpress-auth.conf")
	raw := "ERROR: No failure-id group in '" + filterPath + "'"
	prob := DiagnoseDryRun(p, filterPath, DryRunResult{Raw: raw}, errors.New("exit status 255"))
	if prob == nil || prob.Code != "filter_missing" {
		t.Fatalf("应判定为上游 filter 缺失，实际 %+v", prob)
	}
	if !strings.Contains(prob.Reason, "上游 filter 在本机不适用") {
		t.Errorf("原因应点明是上游 filter 不适配，而不是我们的规则写错：%q", prob.Reason)
	}
	if !strings.Contains(prob.Detail, "No failure-id group") {
		t.Errorf("原始报错应保留在 detail 里供排障：%q", prob.Detail)
	}
	steps := strings.Join(prob.Steps, "\n")
	for _, want := range []string{"删除", "新增模板", "failregex"} {
		if !strings.Contains(steps, want) {
			t.Errorf("步骤缺少 %q：\n%s", want, steps)
		}
	}
}

func TestDiagnoseNoMatch(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(logPath, []byte("nothing to see\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := Templates()["sshd"]
	p.LogPath = slashPath(logPath)
	prob := DiagnoseDryRun(p, "", DryRunResult{Matched: 0, Missed: 1}, nil)
	if prob == nil || prob.Code != "no_match" {
		t.Fatalf("命中 0 条应给出 no_match 诊断，实际 %+v", prob)
	}
	if !strings.Contains(strings.Join(prob.Steps, "\n"), "影子期") {
		t.Errorf("应提示可先用影子期观察：%v", prob.Steps)
	}
	if got := DiagnoseDryRun(p, "", DryRunResult{Matched: 3}, nil); got != nil {
		t.Errorf("有命中时不应返回问题：%+v", got)
	}
}

func TestDiagnoseInvalidLogPath(t *testing.T) {
	p := Templates()["sshd"]
	p.LogPath = "var/log/auth.log"
	prob := DiagnoseDryRun(p, "", DryRunResult{}, nil)
	if prob == nil || prob.Code != "logpath_invalid" {
		t.Fatalf("相对路径应判定为 logpath_invalid，实际 %+v", prob)
	}
	if !strings.Contains(prob.Reason, "绝对路径") {
		t.Errorf("原因应说明需要绝对路径：%q", prob.Reason)
	}
}

// TestLogEmpty：空日志是"还没有样本"，与"命中 0 条"必须能区分开
// （默认开启的蜜罐日志天生就是空的，不能被这条判成规则不匹配）。
func TestLogEmpty(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.log")
	if err := os.WriteFile(empty, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if !LogEmpty(slashPath(empty)) {
		t.Error("0 字节日志应判定为空")
	}
	if err := os.WriteFile(empty, []byte("x\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if LogEmpty(slashPath(empty)) {
		t.Error("有内容时不应判定为空")
	}
	if LogEmpty(slashPath(filepath.Join(dir, "nope.log"))) {
		t.Error("不存在的日志不是空日志（应当是 log_missing）")
	}
}
