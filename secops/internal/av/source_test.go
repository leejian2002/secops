package av

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSourceTarballURLs(t *testing.T) {
	t.Setenv("SECOPS_CLAMAV_SOURCE_URL", "")
	urls := sourceTarballURLs(DefaultSourceVersion)
	if len(urls) < 2 {
		t.Fatalf("默认应给出多个镜像地址，实际 %v", urls)
	}
	if !strings.HasPrefix(urls[0], "https://ghfast.top/https://github.com/Cisco-Talos/clamav/") {
		t.Fatalf("应优先使用镜像，实际首个地址 %q", urls[0])
	}
	last := urls[len(urls)-1]
	if !strings.Contains(last, "github.com/Cisco-Talos/clamav/releases/download/clamav-1.4.7/clamav-1.4.7.tar.gz") {
		t.Fatalf("最后一个地址应为官方直连，实际 %q", last)
	}

	t.Setenv("SECOPS_CLAMAV_SOURCE_URL", " https://a.example/x.tgz , https://b.example/y.tgz ")
	got := sourceTarballURLs("1.4.7")
	if len(got) != 2 || got[0] != "https://a.example/x.tgz" || got[1] != "https://b.example/y.tgz" {
		t.Fatalf("环境变量覆盖应逐项去空格，实际 %v", got)
	}
}

func TestSourceExpectedSHA(t *testing.T) {
	t.Setenv("SECOPS_CLAMAV_SOURCE_SHA256", "")
	if got := sourceExpectedSHA(DefaultSourceVersion); len(got) != 64 {
		t.Fatalf("默认版本应带 64 位 SHA256，实际 %q", got)
	}
	if got := sourceExpectedSHA("9.9.9"); got != "" {
		t.Fatalf("未知版本未提供哈希时应为空，实际 %q", got)
	}
	t.Setenv("SECOPS_CLAMAV_SOURCE_SHA256", "ABCDEF")
	if got := sourceExpectedSHA("9.9.9"); got != "abcdef" {
		t.Fatalf("环境变量哈希应转小写，实际 %q", got)
	}
}

func TestMissingCommands(t *testing.T) {
	old := sourceLookPath
	defer func() { sourceLookPath = old }()
	sourceLookPath = func(name string) (string, error) {
		if name == "make" {
			return "", exec.ErrNotFound
		}
		return "/usr/bin/" + name, nil
	}
	got := missingCommands([]string{"cmake", "make", "gcc"})
	if len(got) != 1 || got[0] != "make" {
		t.Fatalf("应只报告 make 缺失，实际 %v", got)
	}
}

func TestSourceDiskCheck(t *testing.T) {
	old := sourceFreeBytes
	defer func() { sourceFreeBytes = old }()
	j := &sourceJob{buildRoot: t.TempDir()}

	sourceFreeBytes = func(string) (int64, error) { return 1 << 30, nil }
	if _, err := j.checkDisk(); err == nil || !strings.Contains(err.Error(), "磁盘空间不足") {
		t.Fatalf("空间不足应明确报错，实际 %v", err)
	}

	sourceFreeBytes = func(string) (int64, error) { return 8 << 30, nil }
	if out, err := j.checkDisk(); err != nil || !strings.Contains(out, "可用") {
		t.Fatalf("空间充足应通过，实际 out=%q err=%v", out, err)
	}
}

func TestSourceInstallDryRun(t *testing.T) {
	old := detectInstalledVersion
	defer func() { detectInstalledVersion = old }()
	detectInstalledVersion = func() (ClamVersion, string, error) {
		return ClamVersion{}, "", errors.New("none")
	}
	t.Setenv("SECOPS_CLAMAV_BUILD_DIR", t.TempDir())

	p, err := PlanInstall(Distro{ID: "ubuntu", Family: "debian"})
	if err != nil {
		t.Fatal(err)
	}
	res := Install(p, InstallOptions{DryRun: true, FromSource: true})
	if res.Error != "" {
		t.Fatalf("dry-run 不应报错: %s", res.Error)
	}
	if !res.FromSource || res.SourceVersion != DefaultSourceVersion {
		t.Fatalf("结果应标记源码安装与版本，实际 %+v", res)
	}
	if len(res.Steps) < 10 {
		t.Fatalf("源码安装步骤应完整，实际只有 %d 步", len(res.Steps))
	}
	names := []string{}
	var configure StepResult
	for _, s := range res.Steps {
		names = append(names, s.Name)
		if s.Status != "planned" {
			t.Fatalf("dry-run 步骤状态应为 planned，实际 %q（%s）", s.Status, s.Name)
		}
		if strings.Contains(s.Name, "cmake 配置") {
			configure = s
		}
	}
	joinedNames := strings.Join(names, "|")
	for _, needle := range []string{"磁盘", "编译依赖", "Rust", "下载", "解压", "cmake 配置", "编译", "安装到", "配置 clamd", "freshclam", "启动源码版", "EICAR", "清理"} {
		if !strings.Contains(joinedNames, needle) {
			t.Errorf("步骤清单缺少 %q，实际 %v", needle, names)
		}
	}
	joined := strings.Join(configure.Cmd, " ")
	for _, want := range []string{"-DCMAKE_INSTALL_PREFIX=/opt/clamav", "-DENABLE_TESTS=OFF", "-DENABLE_EXAMPLES=OFF", "-DENABLE_MILTER=OFF"} {
		if !strings.Contains(joined, want) {
			t.Errorf("cmake 配置应包含 %q，实际 %q", want, joined)
		}
	}
}

func TestSourceInstallRequiresRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("当前是 root，无法验证非 root 拒绝路径")
	}
	old := detectInstalledVersion
	defer func() { detectInstalledVersion = old }()
	detectInstalledVersion = func() (ClamVersion, string, error) {
		return ClamVersion{}, "", errors.New("none")
	}
	t.Setenv("SECOPS_CLAMAV_BUILD_DIR", t.TempDir())
	p, err := PlanInstall(Distro{ID: "ubuntu", Family: "debian"})
	if err != nil {
		t.Fatal(err)
	}
	res := Install(p, InstallOptions{FromSource: true})
	if !strings.Contains(res.Error, "root") {
		t.Fatalf("非 root 应明确要求 sudo，实际 %q", res.Error)
	}
	if len(res.Steps) != 0 {
		t.Fatalf("非 root 不应执行任何步骤，实际 %+v", res.Steps)
	}
}

func TestDetectPrefersConfiguredSource(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 没有 Unix 可执行位，源码安装只面向 Linux")
	}
	oldPrefix := sourcePrefix
	defer func() { sourcePrefix = oldPrefix }()
	dir := t.TempDir()
	sourcePrefix = dir
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin", "clamdscan")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 没有 clamd.conf 时源码版 clamdscan 不可用，不应被选中。
	if eng, err := Detect(); err == nil && eng.Bin == bin {
		t.Fatalf("缺少配置时不应选中源码版 clamdscan：%+v", eng)
	}

	conf := filepath.Join(dir, "etc", "clamd.conf")
	if err := os.WriteFile(conf, []byte("LocalSocket /tmp/x.ctl\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	eng, err := Detect()
	if err != nil {
		t.Fatal(err)
	}
	if eng.Bin != bin || eng.Conf != conf || eng.Kind != "clamdscan" {
		t.Fatalf("应优先使用源码版并带上配置，实际 %+v", eng)
	}
}

func TestEICARTestString(t *testing.T) {
	if len(eicarTestString) != 68 {
		t.Fatalf("EICAR 标准串应为 68 字节，实际 %d", len(eicarTestString))
	}
	if !strings.HasPrefix(eicarTestString, "X5O!P%@AP") || !strings.HasSuffix(eicarTestString, "$H+H*") {
		t.Fatalf("EICAR 串不符合标准格式：%q", eicarTestString)
	}
}

func TestVerifySourceTarballRejectsHashMismatch(t *testing.T) {
	old := sourceMinTarballBytes
	defer func() { sourceMinTarballBytes = old }()
	sourceMinTarballBytes = 1
	path := filepath.Join(t.TempDir(), "clamav.tar.gz")
	if err := os.WriteFile(path, []byte("not a tarball"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := verifySourceTarball(path, strings.Repeat("0", 64))
	if err == nil || !strings.Contains(err.Error(), "SHA256 不匹配") {
		t.Fatalf("哈希不符应报错，实际 %v", err)
	}
}

func TestSourceDepsPreview(t *testing.T) {
	j := &sourceJob{family: "debian"}
	joined := strings.Join(j.depInstallPreview(), " ")
	if !strings.HasPrefix(joined, "apt-get install -y") || !strings.Contains(joined, "libssl-dev") {
		t.Fatalf("debian 依赖预览不正确：%q", joined)
	}
	j = &sourceJob{family: "plan9"}
	if got := j.depInstallPreview(); len(got) == 0 {
		t.Fatal("未知家族也应给出可读的预览提示")
	}
}

func TestSourceConfigContent(t *testing.T) {
	conf := clamdConfContent("1.4.7", "/var/lib/clamav")
	for _, want := range []string{
		"LocalSocket /run/clamav/clamd-src.ctl",
		"DatabaseDirectory /var/lib/clamav",
		"Foreground yes",
		"MaxThreads 4",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("clamd.conf 缺少 %q：%s", want, conf)
		}
	}
	unit := clamdUnitContent("1.4.7")
	for _, want := range []string{
		"ExecStart=/opt/clamav/sbin/clamd --config-file=/opt/clamav/etc/clamd.conf",
		"RuntimeDirectory=clamav",
		"User=clamav",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("systemd 单元缺少 %q：%s", want, unit)
		}
	}
	fresh := freshclamConfContent("/var/lib/clamav")
	for _, want := range []string{"DatabaseMirror db.local.clamav.net", "DatabaseOwner clamav"} {
		if !strings.Contains(fresh, want) {
			t.Errorf("freshclam.conf 缺少 %q：%s", want, fresh)
		}
	}
}

func TestSourceMinRustVersion(t *testing.T) {
	if !(ClamVersion{1, 75, 0}.Compare(sourceMinRust) < 0) {
		t.Fatal("rustc 1.75 应低于源码构建要求")
	}
	if (ClamVersion{1, 80, 0}).Compare(sourceMinRust) < 0 {
		t.Fatal("rustc 1.80 应满足源码构建要求")
	}
}
