package av

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"secops/internal/distro"
)

// TestClamdForegroundParsing 决定兜底启动用什么 systemd 类型：clamd 自己 fork
// 时必须 Type=forking，否则主进程退出时 systemd 会连同子进程一起收掉。
func TestClamdForegroundParsing(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"source", "Foreground yes\nLocalSocket /run/clamav/clamd-src.ctl\n", true},
		{"distro", "Foreground false\nLocalSocket /var/run/clamav/clamd.ctl\n", false},
		{"commented", "#Foreground yes\n", false},
		{"absent", "LogFile /var/log/clamav/clamd.log\n", false},
	}
	for _, c := range cases {
		p := filepath.Join(dir, c.name+".conf")
		if err := os.WriteFile(p, []byte(c.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := clamdForeground(p); got != c.want {
			t.Fatalf("%s: clamdForeground=%v，期望 %v", c.name, got, c.want)
		}
	}
	if clamdForeground(filepath.Join(dir, "missing.conf")) {
		t.Fatal("配置文件读不到时应按后台 fork 处理")
	}
}

// TestSummarizeEngineOutputCollapsesClamdError 复现用户看到的那一屏重复报错：
// clamd 不在时，clamdscan 对每个文件都打一遍 "Could not connect to clamd ..."。
func TestSummarizeEngineOutputCollapsesClamdError(t *testing.T) {
	line := "ERROR: Could not connect to clamd on LocalSocket /var/run/clamav/clamd.ctl: No such file or directory"
	got := summarizeEngineOutput(strings.Repeat(line+"\n", 40))
	if strings.Contains(got, "Could not connect") {
		t.Fatalf("应转成一句人话，而不是回显原文：%q", got)
	}
	if !strings.Contains(got, "clamd 未运行") || !strings.Contains(got, "/var/run/clamav/clamd.ctl") {
		t.Fatalf("应说清原因与 socket 路径：%q", got)
	}
	if len(got) > 200 {
		t.Fatalf("摘要应很短，实际 %d 字节：%q", len(got), got)
	}
}

func TestSummarizeEngineOutputDedupesLines(t *testing.T) {
	in := "LibClamAV Warning: x\nLibClamAV Warning: x\nsomething else\nLibClamAV Warning: x\n"
	got := summarizeEngineOutput(in)
	if strings.Count(got, "LibClamAV Warning: x") != 1 {
		t.Fatalf("重复行应去重：%q", got)
	}
	if !strings.Contains(got, "something else") {
		t.Fatalf("不同的行要保留：%q", got)
	}
}

func TestDedupeMessages(t *testing.T) {
	got := dedupeMessages([]string{"a", "a", " ", "b", "a", "b"})
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("应去重并保序，得到 %v", got)
	}
}

func TestNeedsStreamFallback(t *testing.T) {
	args := []string{"--fdpass", "--multiscan", "--no-summary", "--file-list=/tmp/x"}
	if !needsStreamFallback(args, "/tmp/x: Not a regular file ERROR") {
		t.Fatal("fdpass 在沙箱里被判 Not a regular file 时应触发 --stream 重试")
	}
	if needsStreamFallback([]string{"--multiscan"}, "Not a regular file") {
		t.Fatal("没有 --fdpass 时不应重试")
	}
	if needsStreamFallback(args, "Eicar-Test-Signature FOUND") {
		t.Fatal("正常命中不应触发重试")
	}
	got := withStream(args)
	if hasArg(got, "--fdpass") || !hasArg(got, "--stream") {
		t.Fatalf("应把 --fdpass 换成 --stream：%v", got)
	}
}

func TestParseLocalSocket(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "clamd.conf")
	body := "#LocalSocket /commented/out.sock\nLogFile /var/log/clamd.log\nLocalSocket /run/test/clamd.sock\n"
	if err := os.WriteFile(conf, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := parseLocalSocket(conf); got != "/run/test/clamd.sock" {
		t.Fatalf("注释行不应生效，得到 %q", got)
	}
	found := false
	for _, s := range socketCandidates() {
		if s == "/var/run/clamav/clamd.ctl" {
			found = true
		}
	}
	if !found {
		t.Fatal("默认候选里应有 Debian 系的 /var/run/clamav/clamd.ctl")
	}
}

// stubRecommend 注入发行版/glibc/已装版本/源版本，覆盖 RecommendInstall 的四条分支。
func stubRecommend(t *testing.T, glibc ClamVersion, glibcErr error,
	installed ClamVersion, installedRaw, candidate string, candErr error) {
	t.Helper()
	oldD, oldV, oldG, oldR := detectDistroInfo, detectInstalledVersion, detectGLIBCVersion, repoCandidate
	t.Cleanup(func() {
		detectDistroInfo, detectInstalledVersion, detectGLIBCVersion, repoCandidate = oldD, oldV, oldG, oldR
	})
	detectDistroInfo = func() (distro.Info, error) {
		return distro.Info{ID: "ubuntu", Family: "debian"}, nil
	}
	detectGLIBCVersion = func() (ClamVersion, string, error) {
		return glibc, glibc.String(), glibcErr
	}
	detectInstalledVersion = func() (ClamVersion, string, error) {
		if installedRaw == "" {
			return ClamVersion{}, "", fmt.Errorf("未安装")
		}
		return installed, installedRaw, nil
	}
	repoCandidate = func(string) (string, error) { return candidate, candErr }
}

func TestRecommendInstallOldGlibcGoesSource(t *testing.T) {
	stubRecommend(t, ClamVersion{Major: 2, Minor: 31}, nil,
		ClamVersion{}, "", "0.103.11-0ubuntu0.20.04.1", nil)
	rec := RecommendInstall()
	if rec.Path != "source" {
		t.Fatalf("glibc 2.31 应走源码构建，得到 %+v", rec)
	}
	if !strings.Contains(rec.Reason, "glibc") || !strings.Contains(rec.Estimate, "源码构建") {
		t.Fatalf("应说明原因与耗时预期：%+v", rec)
	}
}

func TestRecommendInstallEOLRepoVersionGoesSource(t *testing.T) {
	stubRecommend(t, ClamVersion{Major: 2, Minor: 35}, nil,
		ClamVersion{}, "", "1.0.5+dfsg-1", nil)
	rec := RecommendInstall()
	if rec.Path != "source" {
		t.Fatalf("源里 1.0.5 低于 1.4.x，应走源码构建，得到 %+v", rec)
	}
	if !strings.Contains(rec.Reason, "EOL") {
		t.Fatalf("应点明 EOL：%q", rec.Reason)
	}
}

func TestRecommendInstallRecommendedRepoStaysPackage(t *testing.T) {
	stubRecommend(t, ClamVersion{Major: 2, Minor: 35}, nil,
		ClamVersion{}, "", "1.4.3-1", nil)
	rec := RecommendInstall()
	if rec.Path != "package" {
		t.Fatalf("源里已是 1.4.x，应走包管理器，得到 %+v", rec)
	}
}

func TestRecommendInstallProbeFailureFallsBackToInstalled(t *testing.T) {
	stubRecommend(t, ClamVersion{Major: 2, Minor: 35}, nil,
		ClamVersion{Major: 0, Minor: 103}, "ClamAV 0.103.11", "", fmt.Errorf("没有 apt-cache"))
	rec := RecommendInstall()
	if rec.Path != "source" {
		t.Fatalf("探测不到源版本但已装 0.103 时也应走源码构建，得到 %+v", rec)
	}
}
