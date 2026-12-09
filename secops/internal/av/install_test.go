package av

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseOSReleaseFamilies(t *testing.T) {
	cases := []struct {
		name, text, id, family string
		wantErr                bool
	}{
		{"ubuntu", "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nNAME=\"Ubuntu\"\n", "ubuntu", "debian", false},
		{"debian", "ID=debian\nVERSION_ID=\"12\"\n", "debian", "debian", false},
		{"rocky", "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n", "rocky", "rhel", false},
		{"fedora", "ID=fedora\n", "fedora", "fedora", false},
		{"alpine", "ID=alpine\n", "alpine", "alpine", false},
		{"opensuse", "ID=\"opensuse-leap\"\nID_LIKE=\"suse\"\n", "opensuse-leap", "suse", false},
		{"arch", "ID=arch\n", "arch", "arch", false},
		{"unknown", "ID=plan9\n", "plan9", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, err := parseOSRelease(c.text)
			if c.wantErr {
				if err == nil {
					t.Fatalf("应报不支持，实际 family=%q", d.Family)
				}
				return
			}
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if d.ID != c.id || d.Family != c.family {
				t.Fatalf("ID=%q family=%q，期望 %q/%q", d.ID, d.Family, c.id, c.family)
			}
		})
	}
}

func hasCmd(p InstallPlan, bin string, args ...string) bool {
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
		{"debian", "apt-get", []string{"install", "-y", "clamav", "clamav-daemon"}},
		{"rhel", "dnf", []string{"install", "-y", "clamav", "clamd", "clamav-update"}},
		{"fedora", "dnf", []string{"install", "-y", "clamav", "clamd", "clamav-update"}},
		{"suse", "zypper", []string{"--non-interactive", "install", "clamav"}},
		{"arch", "pacman", []string{"-Sy", "--noconfirm", "clamav"}},
		{"alpine", "apk", []string{"add", "--no-cache", "clamav"}},
	}
	for _, c := range cases {
		t.Run(c.family, func(t *testing.T) {
			p, err := PlanInstall(Distro{ID: c.family, Family: c.family})
			if err != nil {
				t.Fatalf("生成计划失败: %v", err)
			}
			if !hasCmd(p, c.bin, c.args...) {
				t.Fatalf("计划缺少命令 %s %v，实际 %+v", c.bin, c.args, p.Steps)
			}
			hasWait := false
			for _, s := range p.Steps {
				if s.WaitDB {
					hasWait = true
				}
			}
			if !hasWait {
				t.Fatal("计划必须包含等待病毒库的步骤，否则 clamd 会在库下载完之前启动失败")
			}
		})
	}
}

func TestPlanInstallDryRun(t *testing.T) {
	p, err := PlanInstall(Distro{ID: "ubuntu", Family: "debian"})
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

func TestDatabaseReady(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SECOPS_CLAMAV_DB", dir)
	if databaseReady() {
		t.Fatal("空目录不应判定为就绪")
	}
	if err := os.WriteFile(filepath.Join(dir, "daily.cld"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !databaseReady() {
		t.Fatal("存在 daily.cld 时应判定为就绪")
	}
}

func TestInstallRequiresRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("当前是 root，无法验证非 root 拒绝路径")
	}
	p, err := PlanInstall(Distro{ID: "ubuntu", Family: "debian"})
	if err != nil {
		t.Fatal(err)
	}
	res := Install(p, InstallOptions{})
	if !strings.Contains(res.Error, "root") {
		t.Fatalf("非 root 应明确要求 sudo，实际 %q", res.Error)
	}
}
