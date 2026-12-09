// install.go 实现 secops av install：按发行版安装 ClamAV 并启动 clamd/freshclam。
//
// 边界（刻意保守）：
//   - 只做"包管理器安装 + 启用官方服务"，不改 ClamAV 配置、不写自定义源；
//   - 必须 root 运行；不支持交叉发行版猜测，识别不了就明确报"需要人工安装什么"；
//   - 服务启动失败不算致命（虚拟机/容器常没有 systemd），但会如实回显每步输出。
package av

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Distro 是从 /etc/os-release 解析出的发行版信息。
type Distro struct {
	ID        string `json:"id"`
	IDLike    string `json:"id_like,omitempty"`
	VersionID string `json:"version_id,omitempty"`
	Name      string `json:"name,omitempty"`
	Family    string `json:"family"`
}

// InstallStep 是安装计划中的一步。
type InstallStep struct {
	Name          string   `json:"name"`
	Cmd           []string `json:"cmd,omitempty"`
	Env           []string `json:"env,omitempty"`
	IgnoreFailure bool     `json:"ignore_failure,omitempty"`
	Service       bool     `json:"service,omitempty"`
	WaitDB        bool     `json:"wait_db,omitempty"`
}

// InstallPlan 是某一发行版的安装计划。
type InstallPlan struct {
	Distro Distro        `json:"distro"`
	Family string        `json:"family"`
	Steps  []InstallStep `json:"steps"`
	Notes  []string      `json:"notes,omitempty"`
}

// DetectDistro 读取 /etc/os-release。
func DetectDistro() (Distro, error) {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return Distro{}, fmt.Errorf("无法读取 /etc/os-release（非 Linux 或精简系统）: %w", err)
	}
	return parseOSRelease(string(b))
}

func parseOSRelease(text string) (Distro, error) {
	kv := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		kv[strings.TrimSpace(k)] = v
	}
	if err := sc.Err(); err != nil {
		return Distro{}, err
	}
	d := Distro{ID: strings.ToLower(kv["ID"]), IDLike: strings.ToLower(kv["ID_LIKE"]),
		VersionID: kv["VERSION_ID"], Name: kv["NAME"]}
	d.Family = familyOf(d.ID, d.IDLike)
	if d.Family == "" {
		return d, fmt.Errorf("不支持或无法识别的发行版 ID=%q ID_LIKE=%q；请手工安装 ClamAV（见 README 6.9）", d.ID, d.IDLike)
	}
	return d, nil
}

func familyOf(id, idLike string) string {
	has := func(s, tok string) bool {
		for _, f := range strings.Fields(s) {
			if f == tok {
				return true
			}
		}
		return false
	}
	switch id {
	case "debian", "ubuntu", "raspbian", "linuxmint", "kali", "pop", "deepin", "devuan":
		return "debian"
	case "fedora":
		return "fedora"
	case "rhel", "centos", "rocky", "almalinux", "ol", "amzn":
		return "rhel"
	case "opensuse-leap", "opensuse-tumbleweed", "sles", "suse":
		return "suse"
	case "arch", "manjaro", "endeavouros":
		return "arch"
	case "alpine":
		return "alpine"
	}
	switch {
	case has(idLike, "debian") || has(idLike, "ubuntu"):
		return "debian"
	case has(idLike, "fedora") || has(idLike, "rhel"):
		return "rhel"
	case has(idLike, "suse"):
		return "suse"
	case has(idLike, "arch"):
		return "arch"
	}
	return ""
}

// PlanInstall 生成安装计划。
func PlanInstall(d Distro) (InstallPlan, error) {
	if d.Family == "" {
		d.Family = familyOf(d.ID, d.IDLike)
	}
	p := InstallPlan{Distro: d, Family: d.Family}
	if p.Family == "" {
		return p, fmt.Errorf("不支持的发行版 %q", d.ID)
	}
	sys := func(name string, ignore bool) InstallStep {
		return InstallStep{Name: name, Cmd: []string{"systemctl", "enable", "--now", name}, IgnoreFailure: ignore, Service: true}
	}
	wait := InstallStep{Name: "等待 ClamAV 病毒库就绪（freshclam）", WaitDB: true}
	switch p.Family {
	case "debian":
		p.Steps = []InstallStep{
			{Name: "apt-get update", Cmd: []string{"apt-get", "update"}},
			{Name: "安装 clamav / clamav-daemon", Cmd: []string{"apt-get", "install", "-y", "clamav", "clamav-daemon"},
				Env: []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a"}},
			sys("clamav-freshclam", true),
			wait,
			sys("clamav-daemon", true),
		}
		p.Notes = append(p.Notes, "Ubuntu/Debian：安装 clamav + clamav-daemon，clamd 通过 unix socket 与 clamdscan 通信。")
	case "rhel", "fedora":
		steps := []InstallStep{}
		if p.Family == "rhel" {
			steps = append(steps, InstallStep{Name: "启用 EPEL（ClamAV 在 EPEL 中）",
				Cmd: []string{"dnf", "install", "-y", "epel-release"}, IgnoreFailure: true})
		}
		steps = append(steps,
			InstallStep{Name: "安装 clamav / clamd / clamav-update",
				Cmd: []string{"dnf", "install", "-y", "clamav", "clamd", "clamav-update"}},
			sys("clamav-freshclam", true),
			wait,
			sys("clamd@scan", true),
		)
		p.Steps = steps
		p.Notes = append(p.Notes, "RHEL/Fedora：EPEL 提供 clamav；clamd 服务单元为 clamd@scan。")
	case "suse":
		p.Steps = []InstallStep{
			{Name: "zypper 安装 clamav", Cmd: []string{"zypper", "--non-interactive", "install", "clamav"}},
			sys("clamav-freshclam", true),
			wait,
			sys("clamd", true),
		}
	case "arch":
		p.Steps = []InstallStep{
			{Name: "pacman 安装 clamav", Cmd: []string{"pacman", "-Sy", "--noconfirm", "clamav"}},
			sys("clamav-freshclam", true),
			wait,
			sys("clamav-daemon", true),
		}
	case "alpine":
		p.Steps = []InstallStep{
			{Name: "apk 安装 clamav", Cmd: []string{"apk", "add", "--no-cache", "clamav", "clamav-daemon"}},
			{Name: "启用 freshclam（OpenRC）", Cmd: []string{"rc-update", "add", "freshclam", "default"}, IgnoreFailure: true, Service: true},
			{Name: "启动 freshclam（OpenRC）", Cmd: []string{"rc-service", "freshclam", "start"}, IgnoreFailure: true, Service: true},
			wait,
			{Name: "启用 clamd（OpenRC）", Cmd: []string{"rc-update", "add", "clamd", "default"}, IgnoreFailure: true, Service: true},
			{Name: "启动 clamd（OpenRC）", Cmd: []string{"rc-service", "clamd", "start"}, IgnoreFailure: true, Service: true},
		}
		p.Notes = append(p.Notes, "Alpine：使用 OpenRC 服务（clamd/freshclam），没有 systemd。")
	default:
		return p, fmt.Errorf("暂不支持发行版家族 %q", p.Family)
	}
	p.Notes = append(p.Notes,
		"首次安装后 freshclam 需要下载数百 MB 病毒库；期间 clamd 可能启动失败，稍后执行 systemctl restart clamav-daemon 或重新运行 av install 即可。",
		"本命令不会修改 ClamAV 配置，也不会自动开启扫描；扫描计划见 config.json 的 av.full_scan_* / av.incremental_*。")
	return p, nil
}

// PlanInstallByID 用于 --distro 覆盖（接受发行版 ID 或家族名）。
func PlanInstallByID(id string) (InstallPlan, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	switch id {
	case "debian", "rhel", "fedora", "suse", "arch", "alpine":
		return PlanInstall(Distro{ID: id, Family: id})
	}
	return PlanInstall(Distro{ID: id, Family: familyOf(id, "")})
}

// InstallOptions 控制安装执行。
type InstallOptions struct {
	DryRun      bool
	WaitSeconds int
	NoService   bool
}

// StepResult 是单步执行结果。
type StepResult struct {
	Name   string   `json:"name"`
	Status string   `json:"status"` // ok|ignored|skipped|error
	Cmd    []string `json:"cmd,omitempty"`
	Output string   `json:"output,omitempty"`
	Error  string   `json:"error,omitempty"`
}

// InstallResult 是整次安装的结果。
type InstallResult struct {
	Distro        Distro       `json:"distro"`
	Family        string       `json:"family"`
	DryRun        bool         `json:"dry_run"`
	Steps         []StepResult `json:"steps"`
	DatabaseReady bool         `json:"database_ready"`
	Engine        string       `json:"engine,omitempty"`
	Version       string       `json:"version,omitempty"`
	Notes         []string     `json:"notes,omitempty"`
	Error         string       `json:"error,omitempty"`
}

func clampOutput(s string) string {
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
	if opt.WaitSeconds <= 0 {
		opt.WaitSeconds = 180
	}
	if opt.DryRun {
		for _, s := range plan.Steps {
			res.Steps = append(res.Steps, StepResult{Name: s.Name, Status: "planned", Cmd: s.Cmd})
		}
		return res
	}
	if os.Geteuid() != 0 {
		res.Error = "需要 root 权限：请用 sudo secops av install 运行"
		return res
	}
	waitSeen := false
	dbReady := true
	for _, step := range plan.Steps {
		if step.WaitDB {
			r := StepResult{Name: step.Name}
			ready, out := waitDatabase(opt.WaitSeconds)
			r.Output = out
			if ready {
				r.Status = "ok"
			} else {
				r.Status = "ignored"
				r.Error = "病毒库在等待时间内未就绪；clamd 可能暂时无法启动"
			}
			waitSeen = true
			dbReady = ready
			res.Steps = append(res.Steps, r)
			continue
		}
		if opt.NoService && step.Service {
			res.Steps = append(res.Steps, StepResult{Name: step.Name, Status: "skipped", Cmd: step.Cmd,
				Error: "--no-service 已跳过"})
			continue
		}
		// 病毒库没就绪时不启动 clamd：它会立即失败，留给用户重跑 av install。
		if waitSeen && !dbReady && step.Service {
			res.Steps = append(res.Steps, StepResult{Name: step.Name, Status: "skipped", Cmd: step.Cmd,
				Error: "病毒库未就绪，跳过启动 clamd；完成下载后重跑 secops av install"})
			continue
		}
		if len(step.Cmd) == 0 {
			continue
		}
		r := StepResult{Name: step.Name, Cmd: step.Cmd}
		cmd := exec.Command(step.Cmd[0], step.Cmd[1:]...)
		cmd.Env = append(os.Environ(), step.Env...)
		out, err := cmd.CombinedOutput()
		r.Output = clampOutput(string(out))
		if err != nil {
			r.Error = err.Error()
			if step.IgnoreFailure {
				r.Status = "ignored"
			} else {
				r.Status = "error"
				res.Steps = append(res.Steps, r)
				res.Error = fmt.Sprintf("%s 失败: %v", step.Name, err)
				res.DatabaseReady = databaseReady()
				return res
			}
		} else {
			r.Status = "ok"
		}
		res.Steps = append(res.Steps, r)
	}

	res.DatabaseReady = databaseReady()
	if eng, err := Detect(); err == nil {
		res.Engine = eng.String()
		res.Version = engineVersion(eng)
	} else {
		res.Notes = append(res.Notes, "安装后仍未找到 clamdscan/clamscan："+err.Error())
	}
	if res.Engine != "" && !res.DatabaseReady {
		res.Notes = append(res.Notes, "已找到扫描器但病毒库未就绪；先运行 sudo freshclam，再启动 clamd。")
	}
	return res
}

func engineVersion(e Engine) string {
	out, err := exec.Command(e.Bin, "--version").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// DatabaseDir 返回 ClamAV 病毒库目录（测试可用 SECOPS_CLAMAV_DB 覆盖）。
func DatabaseDir() string {
	if v := strings.TrimSpace(os.Getenv("SECOPS_CLAMAV_DB")); v != "" {
		return v
	}
	return "/var/lib/clamav"
}

// databaseReady 判断病毒库是否已经下载到本地。
func databaseReady() bool {
	dir := DatabaseDir()
	for _, name := range []string{"main.cvd", "main.cld", "daily.cvd", "daily.cld"} {
		if st, err := os.Stat(filepath.Join(dir, name)); err == nil && !st.IsDir() && st.Size() > 0 {
			return true
		}
	}
	return false
}

// freshclamActive 判断 freshclam 服务是否正在跑（避免手工 freshclam 与它抢日志锁）。
func freshclamActive() bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	return exec.Command("systemctl", "is-active", "--quiet", "clamav-freshclam").Run() == nil
}

// waitDatabase 轮询等待病毒库；超时后尝试手工跑一次 freshclam。
func waitDatabase(seconds int) (bool, string) {
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	for time.Now().Before(deadline) {
		if databaseReady() {
			return true, "病毒库已就绪"
		}
		time.Sleep(5 * time.Second)
	}
	// 服务没在下载时，手工跑一次 freshclam（失败也不致命，输出如实带回）。
	if freshclamActive() {
		return false, "clamav-freshclam 服务仍在下载病毒库，未在等待时间内完成；稍后 systemctl restart clamav-daemon 或重跑 av install"
	}
	if p, err := exec.LookPath("freshclam"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, p, "--quiet")
		out, rerr := cmd.CombinedOutput()
		if databaseReady() {
			return true, "freshclam 已下载病毒库\n" + clampOutput(string(out))
		}
		return false, fmt.Sprintf("freshclam 未完成: %v\n%s", rerr, clampOutput(string(out)))
	}
	return false, "等待超时，且未找到 freshclam 命令"
}
