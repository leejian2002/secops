package pkgmgr

import (
	"strings"
	"testing"
)

// TestAptCommandsCarrySandboxOpt 是防回归的硬约束：secopsd 的 CapabilityBoundingSet
// 不含 SETUID/SETGID，apt 一旦把下载方法降权到 _apt 就会 setgroups 失败（exit 100）。
// 因此每条 apt-get 命令都必须带 -o APT::Sandbox::User=root。
func TestAptCommandsCarrySandboxOpt(t *testing.T) {
	cases := map[string][]string{
		"update":  AptUpdate(),
		"install": AptInstall("clamav", "clamav-daemon"),
		"remove":  AptRemove("clamav"),
	}
	for name, cmd := range cases {
		if cmd[0] != "apt-get" {
			t.Fatalf("%s: 第一条命令应为 apt-get，实际 %q", name, cmd[0])
		}
		if !strings.Contains(strings.Join(cmd, " "), "-o "+AptSandboxUser) {
			t.Fatalf("%s: 缺少 -o %s：%q", name, AptSandboxUser, cmd)
		}
	}
}

// TestAptInstallKeepsPackages 包名不能被参数替换掉（界面会直接展示命令）。
func TestAptInstallKeepsPackages(t *testing.T) {
	cmd := AptInstall("clamav", "clamav-daemon")
	joined := strings.Join(cmd, " ")
	if !strings.Contains(joined, "install") || !strings.Contains(joined, "-y") {
		t.Fatalf("安装命令应含 install -y：%q", cmd)
	}
	if !strings.HasSuffix(joined, "clamav clamav-daemon") {
		t.Fatalf("包名应原样保留在末尾：%q", cmd)
	}
}
