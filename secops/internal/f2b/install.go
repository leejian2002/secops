// install.go 实现 fail2ban 的一键安装（管理台按钮与手工排障共用）。
//
// 边界（与 av install / fw install 一致，刻意保守）：
//   - 只做"系统包管理器安装 + 启用发行版自带服务 + 装后自检"，不写任何 jail、
//     不启用任何规则、不改防火墙；
//   - 必须 root 执行；管理台上由 secopsd（root）代为执行，Web 进程本身仍是普通用户；
//   - 识别不了发行版就明确报"需要人工装什么"，不猜；
//   - 服务启动失败不算成功：装了但没跑会如实报出来（模板仍是不可用的）。
package f2b

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"secops/internal/distro"
	"secops/internal/pkgmgr"
)

// InstallStep 是安装计划中的一步。
type InstallStep struct {
	Name          string   `json:"name"`
	Cmd           []string `json:"cmd,omitempty"`
	Env           []string `json:"env,omitempty"`
	IgnoreFailure bool     `json:"ignore_failure,omitempty"`
	Service       bool     `json:"service,omitempty"`
}

// InstallPlan 是某一发行版的安装计划。
type InstallPlan struct {
	Distro distro.Info   `json:"distro"`
	Family string        `json:"family"`
	Steps  []InstallStep `json:"steps"`
	Notes  []string      `json:"notes,omitempty"`
}

// DetectDistro 读取 /etc/os-release。
func DetectDistro() (distro.Info, error) { return distro.Detect() }

// PlanInstall 生成安装计划。fail2ban 在所有主流发行版仓库里都有包，
// 只有 RHEL/CentOS 系需要先开 EPEL。
func PlanInstall(d distro.Info) (InstallPlan, error) {
	if d.Family == "" {
		d.Family = distro.FamilyOf(d.ID, d.IDLike)
	}
	p := InstallPlan{Distro: d, Family: d.Family}
	if p.Family == "" {
		return p, fmt.Errorf("不支持的发行版 %q：请手工安装 fail2ban（Debian/Ubuntu: apt install fail2ban；RHEL 系: 先启用 EPEL）", d.ID)
	}
	sys := func(name string) InstallStep {
		return InstallStep{Name: "启用并启动 " + name, Cmd: []string{"systemctl", "enable", "--now", name}, Service: true}
	}
	switch p.Family {
	case "debian":
		// apt 命令一律走 pkgmgr：secopsd 的能力集不含 SETUID/SETGID，apt 默认把
		// 下载方法降权到 _apt 会 setgroups 失败（详见 internal/pkgmgr 包注释）。
		p.Steps = []InstallStep{
			{Name: "apt-get update", Cmd: pkgmgr.AptUpdate()},
			{Name: "安装 fail2ban", Cmd: pkgmgr.AptInstall("fail2ban"),
				Env: []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a"}},
			sys("fail2ban"),
		}
		p.Notes = append(p.Notes, "Ubuntu/Debian：安装后由 fail2ban.service 常驻，配置目录 /etc/fail2ban。")
	case "rhel":
		p.Steps = []InstallStep{
			{Name: "启用 EPEL（fail2ban 在 EPEL 中）",
				Cmd: []string{"dnf", "install", "-y", "epel-release"}, IgnoreFailure: true},
			{Name: "安装 fail2ban", Cmd: []string{"dnf", "install", "-y", "fail2ban"}},
			sys("fail2ban"),
		}
		p.Notes = append(p.Notes, "RHEL/CentOS/Rocky/Alma：fail2ban 由 EPEL 提供；EPEL 不可达时会明确报错。")
	case "fedora":
		p.Steps = []InstallStep{
			{Name: "安装 fail2ban", Cmd: []string{"dnf", "install", "-y", "fail2ban"}},
			sys("fail2ban"),
		}
	case "suse":
		p.Steps = []InstallStep{
			{Name: "zypper 安装 fail2ban", Cmd: []string{"zypper", "--non-interactive", "install", "fail2ban"}},
			sys("fail2ban"),
		}
	case "arch":
		p.Steps = []InstallStep{
			{Name: "pacman 安装 fail2ban", Cmd: []string{"pacman", "-Sy", "--noconfirm", "fail2ban"}},
			sys("fail2ban"),
		}
	case "alpine":
		p.Steps = []InstallStep{
			{Name: "apk 安装 fail2ban", Cmd: []string{"apk", "add", "--no-cache", "fail2ban"}},
			{Name: "启用 fail2ban（OpenRC）", Cmd: []string{"rc-update", "add", "fail2ban", "default"},
				IgnoreFailure: true, Service: true},
			{Name: "启动 fail2ban（OpenRC）", Cmd: []string{"rc-service", "fail2ban", "start"},
				IgnoreFailure: true, Service: true},
		}
		p.Notes = append(p.Notes, "Alpine：使用 OpenRC 服务（fail2ban），没有 systemd。")
	default:
		return p, fmt.Errorf("暂不支持发行版家族 %q", p.Family)
	}
	p.Notes = append(p.Notes,
		"安装只装包并启动服务，不会写入任何 jail、不会自动启用模板、也不会改防火墙规则。",
		"装完仍要在本页逐个「启用」模板：每个模板会先渲染 → 写 jail.d → fail2ban-client -t 校验。")
	return p, nil
}

// PlanInstallByID 用于 --distro / 请求体覆盖（接受发行版 ID 或家族名）。
func PlanInstallByID(id string) (InstallPlan, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	switch id {
	case "debian", "rhel", "fedora", "suse", "arch", "alpine":
		return PlanInstall(distro.Info{ID: id, Family: id})
	}
	return PlanInstall(distro.Info{ID: id, Family: distro.FamilyOf(id, "")})
}

// InstallOptions 控制安装执行。
type InstallOptions struct {
	DryRun    bool
	NoService bool
	// FilterDir 用于装后确认发行版自带 filter 是否就位；为空时用 /etc/fail2ban/filter.d。
	FilterDir string
}

// StepResult 是单步执行结果。
type StepResult struct {
	Name   string   `json:"name"`
	Status string   `json:"status"` // planned|ok|ignored|skipped|error
	Cmd    []string `json:"cmd,omitempty"`
	Output string   `json:"output,omitempty"`
	Error  string   `json:"error,omitempty"`
}

// InstallResult 是整次安装的结果。
type InstallResult struct {
	Distro            distro.Info  `json:"distro"`
	Family            string       `json:"family"`
	DryRun            bool         `json:"dry_run"`
	Steps             []StepResult `json:"steps"`
	Available         bool         `json:"available"`
	Version           string       `json:"version,omitempty"`
	ServiceActive     bool         `json:"service_active"`
	ConfigTested      bool         `json:"config_tested"`
	ConfigOutput      string       `json:"config_output,omitempty"`
	FilterDir         string       `json:"filter_dir,omitempty"`
	BaseFilterPresent bool         `json:"base_filter_present"`
	MissingFilters    []string     `json:"missing_filters,omitempty"`
	// NftTables 是 nft 里已经存在的 f2b-* 表；为空只说明还没有产生封禁。
	NftTables []string `json:"f2b_nft_tables,omitempty"`
	Notes     []string `json:"notes,omitempty"`
	Error     string   `json:"error,omitempty"`
}

func clampInstallOutput(s string) string {
	s = strings.TrimSpace(s)
	const max = 4000
	if len(s) > max {
		return s[len(s)-max:]
	}
	return s
}

// Install 执行安装计划。
func Install(plan InstallPlan, opt InstallOptions) InstallResult {
	res := InstallResult{Distro: plan.Distro, Family: plan.Family, DryRun: opt.DryRun, Notes: plan.Notes}
	if opt.DryRun {
		for _, s := range plan.Steps {
			res.Steps = append(res.Steps, StepResult{Name: s.Name, Status: "planned", Cmd: s.Cmd})
		}
		return res
	}
	if os.Geteuid() != 0 {
		res.Error = "需要 root 权限：管理台由 secopsd 执行；手工安装请用 sudo"
		return res
	}

	for _, step := range plan.Steps {
		if opt.NoService && step.Service {
			res.Steps = append(res.Steps, StepResult{Name: step.Name, Status: "skipped", Cmd: step.Cmd,
				Error: "--no-service 已跳过"})
			continue
		}
		if len(step.Cmd) == 0 {
			continue
		}
		r := StepResult{Name: step.Name, Cmd: step.Cmd}
		cmd := exec.Command(step.Cmd[0], step.Cmd[1:]...)
		cmd.Env = append(os.Environ(), step.Env...)
		out, err := cmd.CombinedOutput()
		r.Output = clampInstallOutput(string(out))
		if err != nil {
			r.Error = DiagnoseInstallFailure(step.Name, string(out), err)
			if step.IgnoreFailure {
				r.Status = "ignored"
			} else {
				r.Status = "error"
				res.Steps = append(res.Steps, r)
				res.Error = r.Error
				return res
			}
		} else if unit := systemctlUnit(step); unit != "" && !unitActive(unit) {
			// systemctl enable --now 在单元被启动条件跳过时也可能返回 0，必须复查。
			r.Error = "systemd 单元未处于 active：" + unit
			if step.IgnoreFailure {
				r.Status = "ignored"
			} else {
				r.Status = "error"
				res.Steps = append(res.Steps, r)
				res.Error = step.Name + " 失败：" + r.Error
				return res
			}
		} else {
			r.Status = "ok"
		}
		res.Steps = append(res.Steps, r)
	}

	// 装后自检：命令在不在、服务在不在跑、配置能不能过 -t、filter 是否就位。
	res.Available = Available()
	if res.Available {
		res.Version = ClientVersion()
		res.ServiceActive = ServiceActive()
		if out, err := client("-t"); err == nil {
			res.ConfigTested = true
			res.ConfigOutput = clampInstallOutput(out)
		} else {
			res.ConfigOutput = clampInstallOutput(out + "\n" + err.Error())
			res.Notes = append(res.Notes, "fail2ban-client -t 未通过：配置有误，模板启用会被拒绝，请先看下面的输出。")
		}
		dir := opt.FilterDir
		if dir == "" {
			dir = "/etc/fail2ban/filter.d"
		}
		res.FilterDir = dir
		res.BaseFilterPresent, res.MissingFilters = FilterStatus(dir)
		if ts, err := NftTables(); err == nil {
			res.NftTables = ts
			if len(ts) == 0 {
				res.Notes = append(res.Notes, "nft 里还没有 f2b-* 表：说明尚未发生封禁（首次封禁时自动创建），不是安装失败")
			}
		}
	}
	if !res.Available {
		res.Error = "安装命令已执行完，但仍找不到 fail2ban-client；请检查上面的步骤输出（源里可能没有该包）"
		return res
	}
	if !res.ServiceActive {
		res.Notes = append(res.Notes, "服务未处于运行状态：模板启用后不会立即生效，先 systemctl start fail2ban（或看步骤输出里的启动报错）。")
	}
	return res
}

// FilterStatus 检查发行版自带的基础 filter 是否就位，并列出内置自建 filter 的缺失项。
// 自建 filter（nginx-secops-*）按设计只在启用对应模板时写入，缺失属正常。
func FilterStatus(dir string) (base bool, missing []string) {
	if dir == "" {
		dir = "/etc/fail2ban/filter.d"
	}
	if st, err := os.Stat(filepath.Join(dir, "sshd.conf")); err == nil && !st.IsDir() {
		base = true
	}
	for name := range Filters() {
		if st, err := os.Stat(filepath.Join(dir, name+".conf")); err != nil || st.IsDir() {
			missing = append(missing, name)
		}
	}
	return base, missing
}

// ClientVersion 读取 fail2ban-client 版本（守护进程没跑时也能读）。
func ClientVersion() string {
	out, err := client("--version")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(firstNonEmptyLine(out))
}

// ServiceActive 判断 fail2ban 服务是否在运行（systemd 或 OpenRC）。
func ServiceActive() bool {
	if p, err := exec.LookPath("systemctl"); err == nil {
		if exec.Command(p, "is-active", "--quiet", "fail2ban").Run() == nil {
			return true
		}
		return false
	}
	if p, err := exec.LookPath("rc-service"); err == nil {
		return exec.Command(p, "fail2ban", "status").Run() == nil
	}
	return false
}

func unitActive(unit string) bool {
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
}

func systemctlUnit(step InstallStep) string {
	if !step.Service || len(step.Cmd) == 0 || step.Cmd[0] != "systemctl" {
		return ""
	}
	return step.Cmd[len(step.Cmd)-1]
}

// DiagnoseInstallFailure 把包管理器的原始报错翻译成"下一步该做什么"。
// 管理台直接展示这段文字，因此必须能区分源/网络/权限/锁/依赖冲突。
func DiagnoseInstallFailure(step, output string, err error) string {
	text := strings.ToLower(output + " " + err.Error())
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(text, s) {
				return true
			}
		}
		return false
	}
	switch {
	case errors.Is(err, exec.ErrNotFound) || has("executable file not found", "command not found"):
		return step + " 失败：找不到包管理器命令，请确认系统 PATH 或手工安装 fail2ban"
	case has("failed to setgroups", "failed to setegid", "failed to seteuid"):
		return step + " 失败：包管理器在沙箱内降权失败（运行它的进程能力集不含 SETUID/SETGID），请改用 sudo 手工执行这一步"
	case has("permission denied", "are you root", "you must be root", "operation not permitted"):
		return step + " 失败：权限不足（安装需要 root；管理台由 secopsd 代为执行，手工请加 sudo）"
	case has("could not get lock", "frontend lock", "unable to acquire", "database is locked", "another process") &&
		!has("network"):
		return step + " 失败：包管理器被占用（常见于 unattended-upgrades 或另一个 apt/dnf 正在运行），稍后重试"
	case has("temporary failure resolving", "could not resolve", "network is unreachable", "failed to fetch",
		"cannot download", "connection timed out", "no route to host", "connection refused", "502 bad gateway"):
		return step + " 失败：源不可达或网络不通（DNS/代理/出站防火墙），换镜像源或放通出站后重试"
	case has("unable to locate package", "no package fail2ban", "nothing provides", "unknown package",
		"not found in repositories"):
		return step + " 失败：软件源里没有 fail2ban（RHEL 系需先启用 EPEL），请检查源配置"
	case has("conflicts with", "breaks:", "unmet dependencies", "held broken packages",
		"dependency problems", "has broken dependencies"):
		return step + " 失败：包冲突或依赖不满足，先修复系统依赖（apt --fix-broken install / dnf check / zypper verify）"
	}
	msg := lastNonEmptyLine(output)
	if msg == "" {
		msg = err.Error()
	}
	return step + " 失败：" + msg
}

func lastNonEmptyLine(s string) string {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			return t
		}
	}
	return ""
}
