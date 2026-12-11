package av

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

// TestDebianAptSandboxDisabled 防回归：secopsd 的能力集不含 SETUID/SETGID，
// debian 家族每条 apt-get（含卸载）都必须带 -o APT::Sandbox::User=root，
// 否则一键安装会在 "Failed to setgroups" 上以 exit 100 失败。
func TestDebianAptSandboxDisabled(t *testing.T) {
	p, err := PlanInstall(Distro{ID: "ubuntu", Family: "debian"})
	if err != nil {
		t.Fatal(err)
	}
	steps := append([]InstallStep{}, p.Steps...)
	steps = append(steps, uninstallSteps("debian")...)
	checked := 0
	for _, s := range steps {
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

func TestPlanInstallFamilies(t *testing.T) {
	cases := []struct {
		family string
		bin    string
		args   []string
	}{
		{"debian", "apt-get", []string{"install", "-y", "-o", "APT::Sandbox::User=root", "clamav", "clamav-daemon"}},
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

func TestSystemctlUnit(t *testing.T) {
	if got := systemctlUnit(InstallStep{Service: true, Cmd: []string{"systemctl", "enable", "--now", "clamav-daemon"}}); got != "clamav-daemon" {
		t.Fatalf("systemctl 服务步骤应解析出单元名，实际 %q", got)
	}
	if got := systemctlUnit(InstallStep{Service: true, Cmd: []string{"rc-service", "clamd", "start"}}); got != "" {
		t.Fatalf("非 systemctl 步骤不应解析单元名，实际 %q", got)
	}
	if got := systemctlUnit(InstallStep{Cmd: []string{"systemctl", "start", "x"}}); got != "" {
		t.Fatalf("非服务步骤不应解析单元名，实际 %q", got)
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

func TestParseClamVersion(t *testing.T) {
	cases := []struct {
		in   string
		want ClamVersion
		ok   bool
	}{
		{"ClamAV 1.4.7/28206/Wed Dec  9 14:24:59 2026", ClamVersion{1, 4, 7}, true},
		{"ClamAV 0.103.12/27057/Fri Jul 21 08:00:00 2023", ClamVersion{0, 103, 12}, true},
		{"0.103.12+dfsg-0ubuntu0.20.04.1", ClamVersion{0, 103, 12}, true},
		{"glibc 2.31", ClamVersion{2, 31, 0}, true},
		{"ldd (Ubuntu GLIBC 2.39-0ubuntu8.13) 2.39", ClamVersion{2, 39, 0}, true},
		{"ClamAV 1.5", ClamVersion{1, 5, 0}, true},
		{"没有版本号", ClamVersion{}, false},
		{"", ClamVersion{}, false},
	}
	for _, c := range cases {
		got, ok := ParseClamVersion(c.in)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("ParseClamVersion(%q) = %+v,%v，期望 %+v,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestClamVersionCompare(t *testing.T) {
	cases := []struct {
		a, b ClamVersion
		want int
	}{
		{ClamVersion{1, 4, 7}, ClamVersion{1, 4, 0}, 1},
		{ClamVersion{0, 103, 12}, ClamVersion{1, 4, 0}, -1},
		{ClamVersion{1, 10, 0}, ClamVersion{1, 9, 9}, 1},
		{ClamVersion{1, 4, 0}, ClamVersion{1, 4, 0}, 0},
		{ClamVersion{2, 31, 0}, ClamVersion{2, 34, 0}, -1},
	}
	for _, c := range cases {
		if got := c.a.Compare(c.b); got != c.want {
			t.Errorf("%s.Compare(%s) = %d，期望 %d", c.a, c.b, got, c.want)
		}
	}
}

func TestClamVersionJudgement(t *testing.T) {
	cases := []struct {
		v         ClamVersion
		eol       bool
		recommend bool
		judgement string
	}{
		{ClamVersion{0, 103, 12}, true, false, "EOL"},
		{ClamVersion{1, 3, 9}, false, false, "低于上游推荐"},
		{ClamVersion{1, 4, 0}, false, true, "符合上游推荐"},
		{ClamVersion{1, 5, 4}, false, true, "符合上游推荐"},
	}
	for _, c := range cases {
		if c.v.IsEOL() != c.eol {
			t.Errorf("%s IsEOL = %v，期望 %v", c.v, c.v.IsEOL(), c.eol)
		}
		if c.v.IsRecommended() != c.recommend {
			t.Errorf("%s IsRecommended = %v，期望 %v", c.v, c.v.IsRecommended(), c.recommend)
		}
		if !strings.Contains(c.v.Judgement(), c.judgement) {
			t.Errorf("%s Judgement = %q，应包含 %q", c.v, c.v.Judgement(), c.judgement)
		}
	}
}

func TestCheckRecommendedInstallable(t *testing.T) {
	if err := CheckRecommendedInstallable(ClamVersion{2, 31, 0}); err == nil {
		t.Fatal("glibc 2.31 应判定无法安装 ClamAV 1.4.x")
	} else {
		for _, needle := range []string{"2.34", "源码构建", "22.04"} {
			if !strings.Contains(err.Error(), needle) {
				t.Errorf("报错应包含 %q，实际 %q", needle, err.Error())
			}
		}
	}
	for _, ok := range []ClamVersion{{2, 34, 0}, {2, 39, 0}} {
		if err := CheckRecommendedInstallable(ok); err != nil {
			t.Errorf("glibc %s 应判定可安装，实际 %v", ok, err)
		}
	}
}

func TestDiagnoseFreshclamFailure(t *testing.T) {
	cases := []struct {
		in   string
		eol  bool
		hint string
	}{
		{"ERROR: Can't download daily.cvd from https://database.clamav.net: 403 Forbidden", true, "1.4.x"},
		{"ERROR: 429 Too Many Requests", true, "403/429"},
		{"Your ClamAV installation is OUTDATED!", true, "EOL"},
		{"ERROR: Can't query current.cvd.clamav.net: Name or service not known", false, ""},
		{"", false, ""},
	}
	for _, c := range cases {
		eol, hint := DiagnoseFreshclamFailure(c.in)
		if eol != c.eol {
			t.Errorf("DiagnoseFreshclamFailure(%q) eol = %v，期望 %v", c.in, eol, c.eol)
		}
		if c.eol && !strings.Contains(hint, c.hint) {
			t.Errorf("提示应包含 %q，实际 %q", c.hint, hint)
		}
	}
}

func TestUninstallSteps(t *testing.T) {
	steps := uninstallSteps("debian")
	if len(steps) != 1 || !strings.Contains(strings.Join(steps[0].Cmd, " "), "remove --purge") {
		t.Fatalf("debian 升级前应卸旧版，实际 %+v", steps)
	}
	if steps := uninstallSteps("plan9"); len(steps) != 0 {
		t.Fatalf("未知家族不应生成卸载步骤，实际 %+v", steps)
	}
}

func TestVersionLine(t *testing.T) {
	text := "ERROR: Could not connect to clamd on LocalSocket /run/clamav/clamd-src.ctl: No such file or directory\nClamAV 1.4.7/28207/Thu Dec 10 14:26:00 2026"
	if got := versionLine(text); !strings.HasPrefix(got, "ClamAV 1.4.7/") {
		t.Fatalf("应从多行输出里挑出带版本号的行，实际 %q", got)
	}
	if got := versionLine("ClamAV 1.4.7/28207/Thu Dec 10 14:26:00 2026"); !strings.HasPrefix(got, "ClamAV 1.4.7/") {
		t.Fatalf("单行输出版本行解析失败: %q", got)
	}
}

func TestInstallBlockedWhenRecommendedUnavailable(t *testing.T) {
	oldVer, oldGLIBC := detectInstalledVersion, detectGLIBCVersion
	defer func() { detectInstalledVersion, detectGLIBCVersion = oldVer, oldGLIBC }()
	detectInstalledVersion = func() (ClamVersion, string, error) {
		return ClamVersion{0, 103, 12}, "ClamAV 0.103.12/27057", nil
	}
	detectGLIBCVersion = func() (ClamVersion, string, error) {
		return ClamVersion{2, 31, 0}, "glibc 2.31", nil
	}
	p, err := PlanInstall(Distro{ID: "ubuntu", Family: "debian"})
	if err != nil {
		t.Fatal(err)
	}
	res := Install(p, InstallOptions{Upgrade: true})
	if res.Error == "" {
		t.Fatal("glibc 不满足时应明确报错，不能按成功返回")
	}
	if !strings.Contains(res.Error, "2.34") || !strings.Contains(res.Error, "源码构建") {
		t.Fatalf("报错应说明原因与可执行建议，实际 %q", res.Error)
	}
	if res.UpgradeAttempted {
		t.Fatal("可行性检查失败时不得标记为已尝试升级（更不能先卸载）")
	}
	if len(res.Steps) != 1 || res.Steps[0].Status != "error" {
		t.Fatalf("应留下一条 error 的可行性检查步骤，实际 %+v", res.Steps)
	}
}

func TestInstallDryRunUpgradePrependsUninstall(t *testing.T) {
	oldVer := detectInstalledVersion
	defer func() { detectInstalledVersion = oldVer }()
	detectInstalledVersion = func() (ClamVersion, string, error) {
		return ClamVersion{0, 103, 12}, "ClamAV 0.103.12/27057", nil
	}
	p, err := PlanInstall(Distro{ID: "ubuntu", Family: "debian"})
	if err != nil {
		t.Fatal(err)
	}
	res := Install(p, InstallOptions{DryRun: true, Upgrade: true})
	if !res.UpgradeAttempted || len(res.Steps) != len(p.Steps)+1 {
		t.Fatalf("dry-run 应展示卸载旧版 + 原计划，实际 %+v", res.Steps)
	}
	if res.Steps[0].Status != "planned" || !strings.Contains(res.Steps[0].Name, "卸载") {
		t.Fatalf("第一步应为 planned 的卸载步骤，实际 %+v", res.Steps[0])
	}
}
