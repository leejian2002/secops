// install.go 实现 secops av install：按发行版安装 ClamAV 并启动 clamd/freshclam。
//
// 边界（刻意保守）：
//   - 只做"包管理器安装 + 启用官方服务"，不改 ClamAV 配置、不写自定义源；
//   - 必须 root 运行；不支持交叉发行版猜测，识别不了就明确报"需要人工安装什么"；
//   - 服务启动失败不算致命（虚拟机/容器常没有 systemd），但会如实回显每步输出。
package av

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"secops/internal/distro"
	"secops/internal/pkgmgr"
)

// Distro 是从 /etc/os-release 解析出的发行版信息（与 fw install 共用 distro 包）。
type Distro = distro.Info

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
func DetectDistro() (Distro, error) { return distro.Detect() }

// PlanInstall 生成安装计划。
func PlanInstall(d Distro) (InstallPlan, error) {
	if d.Family == "" {
		d.Family = distro.FamilyOf(d.ID, d.IDLike)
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
		// apt 命令一律走 pkgmgr：secopsd 的能力集不含 SETUID/SETGID，apt 默认把
		// 下载方法降权到 _apt 会 setgroups 失败（详见 internal/pkgmgr 包注释）。
		p.Steps = []InstallStep{
			{Name: "apt-get update", Cmd: pkgmgr.AptUpdate()},
			{Name: "安装 clamav / clamav-daemon", Cmd: pkgmgr.AptInstall("clamav", "clamav-daemon"),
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
	return PlanInstall(Distro{ID: id, Family: distro.FamilyOf(id, "")})
}

// ---- ClamAV 版本判断 ----

// RecommendedSeries 是上游当前推荐的 ClamAV 版本系列；低于它的版本已收不到病毒库更新。
const RecommendedSeries = "1.4.x"

// recommendedVersion 是判断"是否达到上游推荐"的最低版本。
var recommendedVersion = ClamVersion{Major: 1, Minor: 4}

// requiredGLIBC 是 ClamAV 1.4.x 官方二进制包要求的最低 glibc。
var requiredGLIBC = ClamVersion{Major: 2, Minor: 34}

// ClamVersion 是形如 1.4.7 / 2.31 的版本号（缺省的 patch 记为 0）。
type ClamVersion struct {
	Major int `json:"major"`
	Minor int `json:"minor"`
	Patch int `json:"patch"`
}

func (v ClamVersion) String() string { return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch) }

// Compare 返回 -1/0/1。
func (v ClamVersion) Compare(o ClamVersion) int {
	if v.Major != o.Major {
		return cmpInt(v.Major, o.Major)
	}
	if v.Minor != o.Minor {
		return cmpInt(v.Minor, o.Minor)
	}
	return cmpInt(v.Patch, o.Patch)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// IsRecommended 判断版本是否达到上游推荐（1.4.x）。
func (v ClamVersion) IsRecommended() bool { return v.Compare(recommendedVersion) >= 0 }

// IsEOL 判断版本是否属于上游已停止支持的 0.x 系列。
func (v ClamVersion) IsEOL() bool { return v.Major == 0 }

// Judgement 给出可读的版本判断。
func (v ClamVersion) Judgement() string {
	switch {
	case v.IsEOL():
		return "已停止支持（EOL，0.x 系列）"
	case !v.IsRecommended():
		return "低于上游推荐 " + RecommendedSeries
	default:
		return "符合上游推荐 " + RecommendedSeries
	}
}

var versionRe = regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?`)

// ParseClamVersion 从 "ClamAV 1.4.7/..."、"0.103.12+dfsg-..."、"glibc 2.31" 中提取版本号。
func ParseClamVersion(s string) (ClamVersion, bool) {
	m := versionRe.FindStringSubmatch(s)
	if m == nil {
		return ClamVersion{}, false
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return ClamVersion{}, false
	}
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return ClamVersion{}, false
	}
	patch := 0
	if m[3] != "" {
		if patch, err = strconv.Atoi(m[3]); err != nil {
			return ClamVersion{}, false
		}
	}
	return ClamVersion{Major: major, Minor: minor, Patch: patch}, true
}

// 便于单测覆盖"已装低版本/装不上推荐版本"的分支。
var (
	detectInstalledVersion = DetectInstalledVersion
	detectGLIBCVersion     = DetectGLIBC
)

// DetectInstalledVersion 通过 clamscan/clamdscan/freshclam 探测已安装的 ClamAV 版本。
//
// 源码安装的二进制不在默认 PATH 里，先看 /opt/clamav/bin；源码版 clamdscan
// 在没有 clamd.conf 时 --version 会直接报错，此时会自然回退到同目录的 clamscan。
func DetectInstalledVersion() (ClamVersion, string, error) {
	for _, bin := range []string{"clamdscan", "clamscan", "freshclam"} {
		var p string
		if q, ok := sourceBinary(bin); ok {
			p = q
		} else if q, err := exec.LookPath(bin); err == nil {
			p = q
		} else {
			continue
		}
		out, _ := exec.Command(p, "--version").CombinedOutput()
		text := strings.TrimSpace(string(out))
		if v, ok := ParseClamVersion(text); ok {
			return v, versionLine(text), nil
		}
	}
	return ClamVersion{}, "", fmt.Errorf("未探测到已安装的 ClamAV 版本（找不到可用的 clamscan/clamdscan/freshclam）")
}

// versionLine 从多行输出里挑出真正带 ClamAV 版本号的那一行。
// 源码版 clamdscan 在 clamd 未启动时会先打印一行 socket 报错，不能把报错当成版本。
func versionLine(text string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, ok := ParseClamVersion(line); ok && strings.Contains(strings.ToLower(line), "clamav") {
			return line
		}
	}
	return firstLine(text)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

// DetectGLIBC 探测当前系统的 glibc 版本（非 glibc 系统会返回错误，例如 Alpine/musl）。
func DetectGLIBC() (ClamVersion, string, error) {
	if out, _ := exec.Command("getconf", "GNU_LIBC_VERSION").CombinedOutput(); len(out) > 0 {
		text := firstLine(string(out))
		if v, ok := ParseClamVersion(text); ok {
			return v, text, nil
		}
	}
	if out, _ := exec.Command("ldd", "--version").CombinedOutput(); len(out) > 0 {
		text := firstLine(string(out))
		if v, ok := ParseClamVersion(text); ok {
			return v, text, nil
		}
	}
	return ClamVersion{}, "", fmt.Errorf("无法探测 glibc 版本（可能是 musl 系统或缺少 getconf/ldd）")
}

// CheckRecommendedInstallable 判断当前 glibc 能否运行上游推荐的 1.4.x 二进制包。
func CheckRecommendedInstallable(glibc ClamVersion) error {
	if glibc.Compare(requiredGLIBC) >= 0 {
		return nil
	}
	return fmt.Errorf("当前 glibc %s 低于 ClamAV %s 官方二进制包要求的 glibc %s；可执行建议：1) 升级到 glibc ≥ %s 的发行版（如 Ubuntu 22.04+ / Debian 12+）；2) 用 sudo secops av install --from-source 从源码构建 1.4.x（约 4 分钟编译，需要约 6 GB 磁盘）；3) 暂时保留当前版本，但病毒库更新会持续失败",
		glibc.String(), RecommendedSeries, requiredGLIBC.String(), requiredGLIBC.String())
}

// freshclamEOLHint 是识别到 EOL 相关 403/429 后的下一步提示。
const freshclamEOLHint = "freshclam 收到 403/429：上游通常已停止为该 ClamAV 版本提供病毒库更新（0.103 等旧版本已 EOL）。请升级到 1.4.x：sudo secops av install --upgrade；若系统 glibc < 2.34（如 Ubuntu 20.04），发行版源与官方 1.4.x 二进制包都装不上，改用 sudo secops av install --from-source 从源码构建。若只是临时限流（429），可稍后重试或更换镜像。"

// DiagnoseFreshclamFailure 从 freshclam 输出中识别 EOL 相关的 403/429。
func DiagnoseFreshclamFailure(output string) (bool, string) {
	low := strings.ToLower(output)
	for _, s := range []string{
		"your clamav is outdated",
		"installation is outdated",
		"outdated",
		"no longer supported",
		"not supported",
		"out of date",
		"has been deprecated",
		"unsupported version",
	} {
		if strings.Contains(low, s) {
			return true, freshclamEOLHint
		}
	}
	if strings.Contains(low, "403") || strings.Contains(low, "forbidden") ||
		strings.Contains(low, "429") || strings.Contains(low, "too many requests") {
		return true, freshclamEOLHint
	}
	return false, ""
}

// uninstallSteps 返回升级前卸载旧版 ClamAV 的步骤（按发行版家族）。
func uninstallSteps(family string) []InstallStep {
	switch family {
	case "debian":
		return []InstallStep{{Name: "卸载旧版 ClamAV（升级前清理）", IgnoreFailure: true,
			Cmd: pkgmgr.AptRemove("clamav", "clamav-daemon", "clamav-freshclam")}}
	case "rhel", "fedora":
		return []InstallStep{{Name: "卸载旧版 ClamAV（升级前清理）", IgnoreFailure: true,
			Cmd: []string{"dnf", "remove", "-y", "clamav", "clamd", "clamav-update"}}}
	case "suse":
		return []InstallStep{{Name: "卸载旧版 ClamAV（升级前清理）", IgnoreFailure: true,
			Cmd: []string{"zypper", "--non-interactive", "remove", "clamav"}}}
	case "arch":
		return []InstallStep{{Name: "卸载旧版 ClamAV（升级前清理）", IgnoreFailure: true,
			Cmd: []string{"pacman", "-Rns", "--noconfirm", "clamav"}}}
	case "alpine":
		return []InstallStep{{Name: "卸载旧版 ClamAV（升级前清理）", IgnoreFailure: true,
			Cmd: []string{"apk", "del", "clamav", "clamav-daemon"}}}
	}
	return nil
}

// InstallOptions 控制安装执行。
type InstallOptions struct {
	DryRun      bool
	WaitSeconds int
	NoService   bool
	Upgrade     bool // 已装版本低于推荐时，先卸载旧版再安装
	FromSource  bool // 发行版包与官方二进制都不可用时，从源码构建到 /opt/clamav
	// Progress 在每一步开始前回调当前阶段名，供管理台显示"正在装依赖/编译/下载病毒库"。
	// 传 nil 时忽略；回调必须在调用方保证线程安全。
	Progress func(stage string)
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
	Distro           Distro       `json:"distro"`
	Family           string       `json:"family"`
	DryRun           bool         `json:"dry_run"`
	Steps            []StepResult `json:"steps"`
	DatabaseReady    bool         `json:"database_ready"`
	Engine           string       `json:"engine,omitempty"`
	Version          string       `json:"version,omitempty"`
	PreVersion       string       `json:"pre_version,omitempty"`
	PreVersionState  string       `json:"pre_version_state,omitempty"`
	PostVersion      string       `json:"post_version,omitempty"`
	PostVersionState string       `json:"post_version_state,omitempty"`
	Recommended      string       `json:"recommended_version,omitempty"`
	UpgradeAttempted bool         `json:"upgrade_attempted,omitempty"`
	FromSource       bool         `json:"from_source,omitempty"`
	SourceVersion    string       `json:"source_version,omitempty"`
	Notes            []string     `json:"notes,omitempty"`
	Error            string       `json:"error,omitempty"`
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
	if opt.FromSource {
		return installFromSource(plan, opt)
	}
	res := InstallResult{Distro: plan.Distro, Family: plan.Family, DryRun: opt.DryRun,
		Notes: plan.Notes, Recommended: RecommendedSeries}
	if opt.WaitSeconds <= 0 {
		opt.WaitSeconds = 180
	}

	// 安装前探测：先告诉用户当前实际版本，避免"装着旧版还报成功"。
	preVer, preRaw, preErr := detectInstalledVersion()
	outdated := false
	if preErr == nil {
		res.PreVersion = preRaw
		res.PreVersionState = preVer.Judgement()
		outdated = !preVer.IsRecommended()
		if outdated {
			res.Notes = append(res.Notes, fmt.Sprintf("检测到已安装 ClamAV %s（%s）。", preVer.String(), preVer.Judgement()))
		}
	}

	if opt.DryRun {
		if opt.Upgrade && outdated {
			plan.Steps = append(uninstallSteps(plan.Family), plan.Steps...)
			res.UpgradeAttempted = true
			res.Notes = append(res.Notes, "dry-run：实际升级会先检查 glibc ≥ "+requiredGLIBC.String()+"，通过后再卸载旧版本。")
		}
		for _, s := range plan.Steps {
			res.Steps = append(res.Steps, StepResult{Name: s.Name, Status: "planned", Cmd: s.Cmd})
		}
		return res
	}

	// 升级可行性检查放在卸载之前：装不上推荐版本时不动现有安装，避免留下没有扫描器的系统。
	// 该检查只读，放在 root 检查之前也能给非 root 用户一个明确结论。
	if outdated && opt.Upgrade {
		glibc, glibcRaw, glibcErr := detectGLIBCVersion()
		if glibcErr == nil {
			if err := CheckRecommendedInstallable(glibc); err != nil {
				res.Error = fmt.Sprintf("无法把 ClamAV 从 %s 升级到推荐版本 %s：%v", preVer.String(), RecommendedSeries, err)
				res.Steps = append(res.Steps, StepResult{Name: "升级可行性检查", Status: "error", Error: res.Error})
				res.Notes = append(res.Notes, "未卸载现有 ClamAV，避免升级失败后留下没有扫描器的系统。")
				res.DatabaseReady = databaseReady()
				return res
			}
			res.Notes = append(res.Notes, "升级前检查通过："+glibcRaw)
		} else {
			res.Notes = append(res.Notes, "无法确认 glibc 版本（"+glibcErr.Error()+"），继续尝试升级。")
		}
	}

	if os.Geteuid() != 0 {
		res.Error = "需要 root 权限：请用 sudo secops av install 运行"
		return res
	}

	if outdated {
		if !opt.Upgrade {
			res.Notes = append(res.Notes, fmt.Sprintf("如要升级到推荐版本 %s，请加 --upgrade（会先卸载旧版本）；否则安装后的旧版本仍会收不到病毒库更新。", RecommendedSeries))
		} else {
			plan.Steps = append(uninstallSteps(plan.Family), plan.Steps...)
			res.UpgradeAttempted = true
			res.Notes = append(res.Notes, fmt.Sprintf("将先卸载旧版 ClamAV，再安装推荐版本 %s。", RecommendedSeries))
		}
	}

	waitSeen := false
	dbReady := true
	for _, step := range plan.Steps {
		if opt.Progress != nil {
			opt.Progress(step.Name)
		}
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
		} else if unit := systemctlUnit(step); unit != "" && !serviceActive(unit) {
			// systemctl enable --now 在单元被启动条件跳过时仍会返回 0；
			// 不复查就会把“装了但没跑”报成 ok（如 clamav-daemon 缺 main.cvd）。
			r.Error = "systemd 单元未处于 active（可能被启动条件跳过）：" + unit
			if step.IgnoreFailure {
				r.Status = "ignored"
			} else {
				r.Status = "error"
				res.Steps = append(res.Steps, r)
				res.Error = fmt.Sprintf("%s 失败: %s", step.Name, r.Error)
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

	// 安装后再次探测：低于推荐版本必须报错，不能按发行版旧包静默成功。
	if postVer, postRaw, err := detectInstalledVersion(); err == nil {
		res.PostVersion = postRaw
		res.PostVersionState = postVer.Judgement()
		res.Version = postRaw
		if !postVer.IsRecommended() && res.Error == "" {
			res.Error = fmt.Sprintf("安装完成，但 ClamAV 版本为 %s（%s），低于上游推荐 %s；当前包管理器没有提供推荐版本，病毒库更新可能持续返回 403/429。可升级到 glibc ≥ %s 的发行版，或用 sudo secops av install --from-source 从源码构建 1.4.x。",
				postVer.String(), postVer.Judgement(), RecommendedSeries, requiredGLIBC.String())
		}
	} else if res.Engine == "" && res.Error == "" {
		res.Error = fmt.Sprintf("安装后未探测到 ClamAV 版本：%v；请检查上面的安装步骤输出。", err)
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

// systemctlUnit 返回 systemctl 服务步骤的单元名；非 systemctl 步骤返回空。
func systemctlUnit(step InstallStep) string {
	if !step.Service || len(step.Cmd) == 0 || step.Cmd[0] != "systemctl" {
		return ""
	}
	return step.Cmd[len(step.Cmd)-1]
}

// serviceActive 复查 systemd 单元是否真的 active。
func serviceActive(unit string) bool {
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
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
		text := string(out)
		if databaseReady() {
			return true, "freshclam 已下载病毒库\n" + clampOutput(text)
		}
		if eol, hint := DiagnoseFreshclamFailure(text); eol {
			return false, "freshclam 未完成：" + hint + "\n" + clampOutput(text)
		}
		return false, fmt.Sprintf("freshclam 未完成: %v\n%s", rerr, clampOutput(text))
	}
	return false, "等待超时，且未找到 freshclam 命令"
}
