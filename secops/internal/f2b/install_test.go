package f2b

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"secops/internal/distro"
)

func TestPlanInstallFamilies(t *testing.T) {
	cases := []struct {
		family string
		pkg    string
		extra  string // 额外必须出现的字符串（如 RHEL 的 EPEL 步骤）
	}{
		{"debian", "fail2ban", "apt-get"},
		{"rhel", "fail2ban", "epel-release"},
		{"fedora", "fail2ban", "dnf"},
		{"suse", "fail2ban", "zypper"},
		{"arch", "fail2ban", "pacman"},
		{"alpine", "fail2ban", "apk"},
	}
	for _, c := range cases {
		p, err := PlanInstall(distro.Info{ID: c.family, Family: c.family})
		if err != nil {
			t.Fatalf("%s 应能生成安装计划: %v", c.family, err)
		}
		var all []string
		for _, s := range p.Steps {
			all = append(all, strings.Join(s.Cmd, " "))
		}
		joined := strings.Join(all, "\n")
		if !strings.Contains(joined, c.pkg) || !strings.Contains(joined, c.extra) {
			t.Fatalf("%s 安装计划缺少 %q / %q：\n%s", c.family, c.pkg, c.extra, joined)
		}
		if len(p.Notes) == 0 {
			t.Fatalf("%s 应带说明（不会写 jail / 不改防火墙）", c.family)
		}
	}
}

// TestDebianAptSandboxDisabled 与 av/fw 同一条纪律：secopsd 的能力集不含
// SETUID/SETGID，debian 家族的每条 apt-get 都必须关掉 apt 的降权沙箱。
func TestDebianAptSandboxDisabled(t *testing.T) {
	p, err := PlanInstallByID("debian")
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

func TestPlanInstallUnsupported(t *testing.T) {
	if _, err := PlanInstallByID("plan9"); err == nil {
		t.Fatal("未知发行版应报错，而不是猜一个包管理器")
	}
	if p, err := PlanInstallByID("ubuntu"); err != nil || p.Family != "debian" {
		t.Fatalf("ubuntu 应归一为 debian 家族: %+v %v", p.Family, err)
	}
}

func TestInstallDryRunDoesNotExecute(t *testing.T) {
	p, err := PlanInstallByID("debian")
	if err != nil {
		t.Fatal(err)
	}
	res := Install(p, InstallOptions{DryRun: true})
	if len(res.Steps) != len(p.Steps) {
		t.Fatalf("dry-run 应有 %d 步，实际 %d", len(p.Steps), len(res.Steps))
	}
	for _, s := range res.Steps {
		if s.Status != "planned" {
			t.Fatalf("dry-run 每步都应是 planned，实际 %q", s.Status)
		}
		if s.Output != "" {
			t.Fatalf("dry-run 不应执行命令，实际有输出：%s", s.Output)
		}
	}
	if res.Available || res.Error != "" {
		t.Fatalf("dry-run 不应做装后探测：%+v", res)
	}
}

func TestDiagnoseInstallFailure(t *testing.T) {
	cases := []struct {
		name   string
		output string
		err    error
		want   string
	}{
		{"network", "E: Failed to fetch http://archive.ubuntu.com/x\nTemporary failure resolving 'archive.ubuntu.com'",
			&exec.ExitError{}, "网络不通"},
		{"lock", "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1234",
			&exec.ExitError{}, "包管理器被占用"},
		{"missing", "E: Unable to locate package fail2ban", &exec.ExitError{}, "软件源里没有"},
		{"conflict", "dpkg: error processing archive; unmet dependencies", &exec.ExitError{}, "包冲突"},
		{"permission", "Permission denied (you must be root)", &exec.ExitError{}, "权限不足"},
		{"apt-sandbox", "E: Failed to setgroups - setgroups (1: Operation not permitted)",
			&exec.ExitError{}, "沙箱内降权失败"},
		{"unknown", "some unexpected failure", &exec.ExitError{}, "some unexpected failure"},
	}
	for _, c := range cases {
		got := DiagnoseInstallFailure("安装 fail2ban", c.output, c.err)
		if !strings.Contains(got, c.want) {
			t.Fatalf("%s 应包含 %q，实际 %q", c.name, c.want, got)
		}
		if !strings.HasPrefix(got, "安装 fail2ban 失败") {
			t.Fatalf("%s 应以步骤名开头，实际 %q", c.name, got)
		}
	}
}

func TestDiagnoseInstallFailureCommandMissing(t *testing.T) {
	got := DiagnoseInstallFailure("apt-get update", "", exec.ErrNotFound)
	if !strings.Contains(got, "找不到包管理器命令") {
		t.Fatalf("命令缺失应明确报出，实际 %q", got)
	}
}

func TestFilterStatus(t *testing.T) {
	dir := t.TempDir()
	base, missing := FilterStatus(dir)
	if base {
		t.Fatal("空目录不应认为自带 filter 就位")
	}
	if len(missing) != len(Filters()) {
		t.Fatalf("自建 filter 应全部缺失，实际 %d/%d", len(missing), len(Filters()))
	}
	if err := os.WriteFile(filepath.Join(dir, "sshd.conf"), []byte("[Definition]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if base, _ := FilterStatus(dir); !base {
		t.Fatal("写了 sshd.conf 后应判定自带 filter 就位")
	}
}
