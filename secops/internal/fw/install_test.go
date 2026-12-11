package fw

import (
	"os"
	"strings"
	"testing"

	"secops/internal/distro"
)

func hasInstallCmd(p InstallPlan, bin string, args ...string) bool {
	for _, s := range p.Steps {
		if len(s.Cmd) == 0 || s.Cmd[0] != bin {
			continue
		}
		joined := strings.Join(s.Cmd, " ")
		needle := strings.Join(append([]string{bin}, args...), " ")
		if strings.Contains(joined, needle) {
			return true
		}
	}
	return false
}

func TestPlanInstallFamilies(t *testing.T) {
	cases := []struct {
		family string
		bin    string
		args   []string
	}{
		{"debian", "apt-get", []string{"install", "-y", "-o", "APT::Sandbox::User=root", "nftables"}},
		{"rhel", "dnf", []string{"install", "-y", "nftables"}},
		{"fedora", "dnf", []string{"install", "-y", "nftables"}},
		{"suse", "zypper", []string{"--non-interactive", "install", "nftables"}},
		{"arch", "pacman", []string{"-Sy", "--noconfirm", "nftables"}},
		{"alpine", "apk", []string{"add", "--no-cache", "nftables"}},
	}
	for _, c := range cases {
		t.Run(c.family, func(t *testing.T) {
			p, err := PlanInstall(distro.Info{ID: c.family, Family: c.family})
			if err != nil {
				t.Fatalf("生成计划失败: %v", err)
			}
			if !hasInstallCmd(p, c.bin, c.args...) {
				t.Fatalf("计划缺少命令 %s %v，实际 %+v", c.bin, c.args, p.Steps)
			}
			// 安全不变量：绝不 enable/start nftables.service（默认配置会 flush ruleset）
			for _, s := range p.Steps {
				if strings.Contains(strings.Join(s.Cmd, " "), "enable") && strings.Contains(strings.Join(s.Cmd, " "), "nftables") {
					t.Fatalf("计划不应启用 nftables.service: %v", s.Cmd)
				}
			}
		})
	}
}

// TestDebianAptSandboxDisabled 与 av/f2b 同一条纪律：secopsd 的能力集不含
// SETUID/SETGID，debian 家族的每条 apt-get 都必须关掉 apt 的降权沙箱。
func TestDebianAptSandboxDisabled(t *testing.T) {
	p, err := PlanInstall(distro.Info{ID: "ubuntu", Family: "debian"})
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, s := range p.Steps {
		if len(s.Cmd) == 0 || s.Cmd[0] != "apt-get" {
			continue
		}
		checked++
		if !strings.Contains(strings.Join(s.Cmd, " "), "-o APT::Sandbox::User=root") {
			t.Fatalf("apt 步骤缺少沙箱参数 %q：%v", s.Name, s.Cmd)
		}
	}
	if checked == 0 {
		t.Fatal("debian 计划里应有 apt-get 步骤")
	}
}

func TestPlanInstallDryRun(t *testing.T) {
	p, err := PlanInstall(distro.Info{ID: "ubuntu", Family: "debian"})
	if err != nil {
		t.Fatal(err)
	}
	res := Install(p, InstallOptions{DryRun: true})
	if res.Error != "" {
		t.Fatalf("dry-run 不应报错: %s", res.Error)
	}
	if len(res.Steps) != len(p.Steps) {
		t.Fatalf("dry-run 应列出全部 %d 步，实际 %d", len(p.Steps), len(res.Steps))
	}
	for _, s := range res.Steps {
		if s.Status != "planned" {
			t.Fatalf("dry-run 步骤状态应为 planned，实际 %q", s.Status)
		}
	}
}

func TestPlanInstallByID(t *testing.T) {
	for _, id := range []string{"debian", "ubuntu", "rhel", "fedora", "suse", "arch", "alpine"} {
		if _, err := PlanInstallByID(id); err != nil {
			t.Errorf("PlanInstallByID(%q) 失败: %v", id, err)
		}
	}
	if _, err := PlanInstallByID("plan9"); err == nil {
		t.Error("未知发行版应报错")
	}
}

func TestInstallSkipsWhenNftPresent(t *testing.T) {
	if look("nft") == "" {
		t.Skip("当前机器没有 nft，无法验证幂等短路")
	}
	p, err := PlanInstall(distro.Info{ID: "ubuntu", Family: "debian"})
	if err != nil {
		t.Fatal(err)
	}
	res := Install(p, InstallOptions{})
	if !res.AlreadyInstalled || res.Error != "" {
		t.Fatalf("已安装 nft 时应幂等返回，实际 %+v", res)
	}
}

func TestInstallRequiresRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("当前是 root，无法验证非 root 拒绝路径")
	}
	if look("nft") != "" {
		t.Skip("当前机器已有 nft，走幂等短路而不是 root 检查")
	}
	p, err := PlanInstall(distro.Info{ID: "ubuntu", Family: "debian"})
	if err != nil {
		t.Fatal(err)
	}
	res := Install(p, InstallOptions{})
	if !strings.Contains(res.Error, "root") {
		t.Fatalf("非 root 应明确要求 sudo，实际 %q", res.Error)
	}
}
