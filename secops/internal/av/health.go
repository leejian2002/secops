// health.go：扫描前的引擎体检与"用哪个引擎扫"的决策。
//
// 背景：debian 系可以只装 clamav（CLI）而没装 clamav-daemon，此时 clamdscan 二进制存在、
// 但 /var/run/clamav/clamd.ctl 不存在。旧逻辑只看二进制，于是每次扫描都抛一屏
// "Could not connect to clamd"，用户看不出到底是没装还是没启动。
//
// 这里把状态拆成三档（未安装 / 已装但 clamd 未运行 / 可用），并给出可执行的降级路径：
//   - 可用：clamdscan（复用常驻 clamd，最快）；
//   - clamd 未运行：先尝试启动发行版服务并等 socket，起不来再降级 clamscan
//     （每次扫描重新加载签名，明显更慢，但功能可用）；
//   - 未安装：明确报"先安装"，由管理台的一键安装入口接手。
package av

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"secops/internal/distro"
)

// 引擎状态取值。
const (
	StateNotInstalled = "not_installed"
	StateClamdDown    = "clamd_down"
	StateReady        = "ready"
)

// EngineStatus 是管理台"扫描前体检"的结果。
type EngineStatus struct {
	State         string `json:"state"`
	Kind          string `json:"kind,omitempty"` // clamdscan | clamscan
	Bin           string `json:"bin,omitempty"`
	Version       string `json:"version,omitempty"`
	ClamdSocket   string `json:"clamd_socket,omitempty"`
	SocketExists  bool   `json:"socket_exists"`
	DatabaseReady bool   `json:"database_ready"`
	DatabaseDir   string `json:"database_dir,omitempty"`
	// Recommended 表示已装版本是否达到上游推荐（1.4.x）；false 时界面应给"安装/升级"而不是"启动 clamd"。
	Recommended bool   `json:"recommended"`
	Message     string `json:"message"`
}

// DatabaseReady 对外暴露病毒库是否就绪（install 自检与管理台都用它）。
func DatabaseReady() bool { return databaseReady() }

// socketCandidates 返回可能存在的 clamd LocalSocket 路径：
// 先读源码版与发行版的 clamd.conf，再补各家族的默认值。
func socketCandidates() []string {
	var out []string
	for _, conf := range []string{
		sourceClamdConf(),
		"/etc/clamav/clamd.conf",
		"/etc/clamd.conf",
		"/etc/clamd.d/scan.conf",
	} {
		if conf == "" {
			continue
		}
		if s := parseLocalSocket(conf); s != "" {
			out = append(out, s)
		}
	}
	out = append(out,
		"/var/run/clamav/clamd.ctl", "/run/clamav/clamd.ctl",
		"/var/run/clamd.scan/clamd.sock", "/run/clamd.scan/clamd.sock",
		"/var/run/clamav/clamd.sock", "/run/clamav/clamd.sock",
	)
	seen := map[string]bool{}
	var uniq []string
	for _, s := range out {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		uniq = append(uniq, s)
	}
	return uniq
}

var reLocalSocket = regexp.MustCompile(`(?m)^\s*LocalSocket\s+(\S+)`)

// parseLocalSocket 从 clamd.conf 里取 LocalSocket（被注释掉的行不算）。
func parseLocalSocket(conf string) string {
	b, err := os.ReadFile(conf)
	if err != nil {
		return ""
	}
	m := reLocalSocket.FindStringSubmatch(string(b))
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func existingSocket() string {
	for _, s := range socketCandidates() {
		if st, err := os.Stat(s); err == nil && !st.IsDir() {
			return s
		}
	}
	return ""
}

func findBin(name string) string {
	if p, ok := sourceBinary(name); ok {
		return p
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

// Status 做一次只读体检（不启动服务、不改任何文件），供管理台展示。
func Status() EngineStatus {
	clamdscan := findBin("clamdscan")
	clamscan := findBin("clamscan")
	sock := existingSocket()
	st := EngineStatus{
		ClamdSocket:   sock,
		SocketExists:  sock != "",
		DatabaseReady: databaseReady(),
		DatabaseDir:   DatabaseDir(),
	}
	if v, raw, err := DetectInstalledVersion(); err == nil {
		st.Version = raw
		st.Recommended = v.IsRecommended()
	}
	switch {
	case clamdscan == "" && clamscan == "":
		st.State = StateNotInstalled
		st.Message = "未安装 ClamAV（找不到 clamscan / clamdscan），请先安装"
	case sock != "" && clamdscan != "":
		st.State = StateReady
		st.Kind = "clamdscan"
		st.Bin = clamdscan
		st.Message = "可用：clamd 在跑（" + sock + "），扫描走 clamdscan（复用常驻守护进程，最快）"
	case clamdscan == "":
		st.State = StateReady
		st.Kind = "clamscan"
		st.Bin = clamscan
		st.Message = "可用但只有 clamscan（没装 clamdscan）：每次扫描都会重新加载签名，速度明显更慢"
	default:
		st.State = StateClamdDown
		st.Kind = "clamdscan"
		st.Bin = clamdscan
		st.Message = "已安装 ClamAV，但 clamd 未运行（" + strings.Join([]string{
			"/var/run/clamav/clamd.ctl", "/run/clamd.scan/clamd.sock",
		}, " / ") + " 均不存在）：扫描时会先尝试启动 clamav-daemon，起不来就降级用 clamscan（每次重新加载签名，明显更慢）"
	}
	return st
}

// clamdUnits 是各家族可能使用的 clamd 服务名，按优先级排列。
func clamdUnits() []string {
	units := []string{}
	if sourceClamdConf() != "" {
		units = append(units, sourceUnitName)
	}
	return append(units, "clamav-daemon", "clamd@scan", "clamd")
}

// tryStartClamd 尝试启动 clamd 服务，并在 wait 内等待 socket 出现。
// 返回实际启动成功的单元名与最后一次失败输出（都用于界面说明）。
func tryStartClamd(wait time.Duration) (unit, out string) {
	if _, err := exec.LookPath("systemctl"); err == nil {
		for _, u := range clamdUnits() {
			if exec.Command("systemctl", "is-active", "--quiet", u).Run() == nil {
				unit = u
				break
			}
			b, err := exec.Command("systemctl", "start", u).CombinedOutput()
			msg := strings.TrimSpace(string(b))
			// systemctl start 在"条件不满足"时也返回 0，但单元根本没跑；
			// 这里补一句人能看懂的原因（Ubuntu 的 clamav-daemon 要求 main.cvd，
			// 而 ClamAV 1.4+ 已不再分发 main 库，属于最常见的起不来原因）。
			if err == nil && exec.Command("systemctl", "is-active", "--quiet", u).Run() != nil && msg == "" {
				if cond := conditionResult(u); cond != "" && cond != "yes" {
					msg = "单元 " + u + " 被 systemd 条件跳过（ConditionResult=" + cond +
						"）；常见原因是缺 /var/lib/clamav/main.cvd（ClamAV 1.4+ 已不再分发 main 库）"
				}
			}
			// 只保留第一个有内容的报错：最后一个往往是 "clamd.service not found"，
			// 会把真正的原因（例如 clamav-daemon 被 mask）盖掉。
			if out == "" && msg != "" {
				out = msg
			}
			if err == nil && exec.Command("systemctl", "is-active", "--quiet", u).Run() == nil {
				unit = u
				break
			}
		}
	} else if p, err := exec.LookPath("rc-service"); err == nil {
		b, err := exec.Command(p, "clamd", "start").CombinedOutput()
		out = strings.TrimSpace(string(b))
		if err == nil {
			unit = "clamd"
		}
	}
	if unit == "" {
		return "", out
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if existingSocket() != "" {
			return unit, out
		}
		time.Sleep(500 * time.Millisecond)
	}
	return unit, out
}

// directClamdUnit 是"发行版服务单元起不来时用 clamd 二进制兜底"的 transient unit 名。
const directClamdUnit = "secops-clamd"

// StartClamd 把 clamd 拉起来并等到 socket 出现，供管理台「启动 clamd」按钮使用。
//
// 先走发行版服务单元（与扫描前自动启动同一套）；单元被 systemd 启动条件跳过时
// （Ubuntu 的 clamav-daemon 要求 /var/lib/clamav/main.cvd，而 ClamAV 1.4+ 已不再
// 分发 main 库），再直接用 clamd 二进制拉起：补建 socket 目录，用 transient unit
// 驻留（secopsd 重启不会带走它）。返回新的体检结果与人能看懂的过程说明。
func StartClamd(wait time.Duration) (EngineStatus, string, error) {
	if wait <= 0 {
		wait = 30 * time.Second
	}
	var notes []string
	unit, out := tryStartClamd(wait)
	if existingSocket() != "" {
		if unit != "" {
			notes = append(notes, "已启动服务 "+unit)
		}
		return Status(), strings.Join(notes, "；"), nil
	}
	switch {
	case unit != "":
		notes = append(notes, "已尝试启动服务 "+unit+"，但未等到 socket")
	case out != "":
		notes = append(notes, "服务启动未成功："+firstLine(out))
	default:
		notes = append(notes, "没有可启动的 clamd 服务单元")
	}

	out2, derr := startClamdDirect(wait)
	if derr != nil {
		if s := strings.TrimSpace(out2); s != "" {
			notes = append(notes, firstLine(s))
		}
		notes = append(notes, derr.Error())
		return Status(), strings.Join(notes, "；"), fmt.Errorf("%s", strings.Join(notes, "；"))
	}
	st := Status()
	if st.State != StateReady {
		notes = append(notes, "clamd 已拉起，但引擎仍不可用："+st.Message)
		return st, strings.Join(notes, "；"), fmt.Errorf("%s", strings.Join(notes, "；"))
	}
	notes = append(notes, "已直接拉起 clamd（transient unit "+directClamdUnit+"）并等到了 socket")
	return st, strings.Join(notes, "；"), nil
}

// startClamdDirect 绕过被条件跳过的发行版单元，直接用 clamd 二进制启动。
func startClamdDirect(wait time.Duration) (string, error) {
	bin := clamdBinary()
	if bin == "" {
		return "", fmt.Errorf("找不到 clamd 可执行文件")
	}
	conf := clamdConfPath()
	if conf == "" {
		return "", fmt.Errorf("找不到 clamd.conf，无法直接启动 clamd")
	}
	var log strings.Builder
	// clamd 会先降权到 clamav 再创建 socket 目录；/run 是 tmpfs，重启后目录不在了。
	if sock := parseLocalSocket(conf); sock != "" {
		dir := filepath.Dir(sock)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return log.String(), fmt.Errorf("创建 socket 目录 %s 失败: %v", dir, err)
		}
		if u, err := user.Lookup("clamav"); err == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			_ = os.Chown(dir, uid, gid)
		}
	}
	args := append([]string{bin}, "--config-file="+conf)
	if _, err := exec.LookPath("systemd-run"); err == nil {
		cmdArgs := []string{"systemd-run", "--unit", directClamdUnit, "--collect",
			"--description", "secops: clamd (fallback)"}
		if !clamdForeground(conf) {
			// 发行版默认让 clamd 自己 fork；transient unit 用 Type=forking 才不会
			// 在主进程退出时把子进程一起收掉（KillMode=control-group）。
			cmdArgs = append(cmdArgs, "--property=Type=forking", "--property=GuessMainPID=yes")
		}
		cmdArgs = append(cmdArgs, args...)
		// 上一次残留的失败单元会让同名 run 直接报错，先清掉。
		_ = exec.Command("systemctl", "reset-failed", directClamdUnit).Run()
		out, err := exec.Command(cmdArgs[0], cmdArgs[1:]...).CombinedOutput()
		log.WriteString(strings.TrimSpace(string(out)))
		if err != nil {
			return log.String(), fmt.Errorf("systemd-run 启动 clamd 失败: %v", err)
		}
	} else {
		cmd := exec.Command(args[0], args[1:]...)
		if err := cmd.Start(); err != nil {
			return log.String(), fmt.Errorf("直接启动 clamd 失败: %v", err)
		}
		fmt.Fprintf(&log, "非 systemd 环境：已在后台启动 clamd（pid %d）", cmd.Process.Pid)
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if existingSocket() != "" {
			return log.String(), nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return log.String(), fmt.Errorf("clamd 已拉起，但 %s 内没等到 socket", wait)
}

// clamdBinary 返回可用于直接启动的 clamd：源码版在 sbin 下（不在 PATH 里）。
func clamdBinary() string {
	for _, p := range []string{
		filepath.Join(sourcePrefix, "sbin", "clamd"),
		"/usr/sbin/clamd",
		"/usr/local/sbin/clamd",
	} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p
		}
	}
	if p, err := exec.LookPath("clamd"); err == nil {
		return p
	}
	return ""
}

// clamdConfPath 返回第一个存在的 clamd.conf（顺序与 socketCandidates 一致）。
func clamdConfPath() string {
	for _, conf := range []string{
		sourceClamdConf(), "/etc/clamav/clamd.conf", "/etc/clamd.conf", "/etc/clamd.d/scan.conf",
	} {
		if conf == "" {
			continue
		}
		if st, err := os.Stat(conf); err == nil && !st.IsDir() {
			return conf
		}
	}
	return ""
}

var reClamdForeground = regexp.MustCompile(`(?mi)^\s*Foreground\s+(yes|true|1)\s*$`)

// clamdForeground 判断 clamd.conf 是否要求前台运行（决定 transient unit 的类型）。
func clamdForeground(conf string) bool {
	b, err := os.ReadFile(conf)
	if err != nil {
		return false
	}
	return reClamdForeground.Match(b)
}

// SelectEngine 决定本次扫描用哪个引擎：
//   - 能连上 clamd → clamdscan；
//   - 装了但 clamd 没跑 → 先尝试启动（autoStart），socket 就绪则仍用 clamdscan；
//   - 起不来 → 降级 clamscan，并在 note 里写清原因；
//   - 完全没装 → 返回错误，让调用方提示"先安装"。
func SelectEngine(autoStart bool, wait time.Duration) (Engine, string, error) {
	if wait <= 0 {
		wait = 20 * time.Second
	}
	st := Status()
	switch st.State {
	case StateReady:
		note := ""
		if st.Kind == "clamscan" {
			note = "只有 clamscan 可用：每次扫描会重新加载签名，速度明显更慢"
		}
		return Engine{Bin: st.Bin, Kind: st.Kind, Conf: engineConf(st.Kind)}, note, nil
	case StateClamdDown:
		note := "clamd 未运行（socket 不存在）"
		if autoStart {
			unit, out := tryStartClamd(wait)
			if unit != "" && existingSocket() != "" {
				if p := findBin("clamdscan"); p != "" {
					return Engine{Bin: p, Kind: "clamdscan", Conf: engineConf("clamdscan")},
						note + "；已自动启动 " + unit + " 并等到了 socket", nil
				}
			}
			if unit != "" {
				note += "；已尝试启动 " + unit + "，但 " + fmt.Sprintf("%.0f", wait.Seconds()) + " 秒内没等到 socket"
			} else if out != "" {
				note += "；尝试启动 clamav-daemon 失败：" + firstLine(out)
			} else {
				note += "；没有可启动的 clamd 服务单元（clamav-daemon / clamd@scan）"
			}
		}
		if p := findBin("clamscan"); p != "" {
			return Engine{Bin: p, Kind: "clamscan"}, note + "；已降级用 clamscan（每次扫描重新加载签名，明显更慢）", nil
		}
		if p := findBin("clamdscan"); p != "" {
			// 没装 clamscan 时的最后手段：仍然交给 clamdscan，让它如实报连不上。
			return Engine{Bin: p, Kind: "clamdscan", Conf: engineConf("clamdscan")}, note, nil
		}
		return Engine{}, note, fmt.Errorf("ClamAV 已安装但 clamd 未运行，且找不到 clamscan 可降级：请启动 clamav-daemon")
	default:
		return Engine{}, "", fmt.Errorf("未安装 ClamAV（找不到 clamscan/clamdscan）：请先在管理台一键安装")
	}
}

// engineConf 返回源码版 clamdscan 需要的 --config-file。
func engineConf(kind string) string {
	if kind == "clamdscan" {
		return sourceClamdConf()
	}
	return ""
}

// conditionResult 返回 systemd 单元的 ConditionResult（yes/no）；拿不到时返回空。
func conditionResult(unit string) string {
	out, err := exec.Command("systemctl", "show", "-p", "ConditionResult", "--value", unit).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// InstallRecommendation 描述管理台一键安装本次该走哪条路径。
type InstallRecommendation struct {
	Family           string `json:"family"`
	Path             string `json:"path"` // package | source
	Reason           string `json:"reason"`
	Glibc            string `json:"glibc,omitempty"`
	RepoVersion      string `json:"repo_version,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	Estimate         string `json:"estimate"`
	ProbeError       string `json:"probe_error,omitempty"`
}

// 便于单测注入。
var (
	detectDistroInfo = distro.Detect
	repoCandidate    = RepoCandidateVersion
)

// RecommendInstall 复用 CLI 的判断口径：
// glibc < 2.34（官方 1.4.x 包跑不起来）或源里/已装版本低于 1.4.x（0.103/1.0.x 已 EOL，
// 病毒库更新会 403/429）时走源码构建，否则走包管理器。
func RecommendInstall() InstallRecommendation {
	rec := InstallRecommendation{Path: "package", Reason: "按发行版包管理器安装，病毒库能正常更新"}
	info, err := detectDistroInfo()
	if err != nil {
		rec.ProbeError = "无法识别发行版：" + err.Error()
		rec.Estimate = "按包管理器安装"
		return rec
	}
	rec.Family = info.Family

	glibc, glibcRaw, glibcErr := detectGLIBCVersion()
	if glibcErr == nil {
		rec.Glibc = glibcRaw
	}
	installed, installedRaw, _ := detectInstalledVersion()
	if installedRaw != "" {
		rec.InstalledVersion = installedRaw
	}
	if v, verr := repoCandidate(info.Family); verr == nil {
		rec.RepoVersion = v
	} else if rec.ProbeError == "" {
		rec.ProbeError = "无法探测软件源版本：" + verr.Error()
	}

	if glibcErr == nil && glibc.Compare(requiredGLIBC) < 0 {
		rec.Path = "source"
		rec.Reason = fmt.Sprintf("glibc %s 低于 ClamAV %s 官方包要求的 %s，发行版源里的版本也已经 EOL，只能源码构建",
			glibc.String(), RecommendedSeries, requiredGLIBC.String())
		rec.Estimate = "源码构建：编译约 4 分钟 + 首次病毒库下载十几分钟"
		return rec
	}
	candVer, candOK := ParseClamVersion(rec.RepoVersion)
	switch {
	case candOK && !candVer.IsRecommended():
		rec.Path = "source"
		rec.Reason = fmt.Sprintf("软件源里是 ClamAV %s（低于 %s，已 EOL，病毒库更新会 403/429），走源码构建安装 1.4.x",
			candVer.String(), RecommendedSeries)
		rec.Estimate = "源码构建：编译约 4 分钟 + 首次病毒库下载十几分钟"
	case !candOK && installedRaw != "" && !installed.IsRecommended():
		rec.Path = "source"
		rec.Reason = fmt.Sprintf("已安装 ClamAV %s（低于 %s，已 EOL），且探测不到源里有更新版本，走源码构建",
			installed.String(), RecommendedSeries)
		rec.Estimate = "源码构建：编译约 4 分钟 + 首次病毒库下载十几分钟"
	case rec.RepoVersion == "":
		rec.Reason = "探测不到软件源版本，先按包管理器安装；若装到 EOL 版本，界面会提示改用源码构建"
	}
	return rec
}

// RepoCandidateVersion 读取包管理器里 clamav 的候选版本（只读，不安装）。
func RepoCandidateVersion(family string) (string, error) {
	type probe struct {
		bin  string
		args []string
		re   *regexp.Regexp
	}
	var p probe
	switch family {
	case "debian":
		p = probe{"apt-cache", []string{"policy", "clamav"}, regexp.MustCompile(`(?m)^\s*Candidate:\s*(\S+)`)}
	case "rhel", "fedora", "suse":
		p = probe{"dnf", []string{"info", "-q", "clamav"}, regexp.MustCompile(`(?m)^\s*Version\s*:\s*(\S+)`)}
	case "arch":
		p = probe{"pacman", []string{"-Si", "clamav"}, regexp.MustCompile(`(?m)^\s*Version\s*:\s*(\S+)`)}
	default:
		return "", fmt.Errorf("暂不支持探测该发行版的软件源版本")
	}
	if family == "suse" {
		p.bin, p.args = "zypper", []string{"--non-interactive", "info", "clamav"}
	}
	if _, err := exec.LookPath(p.bin); err != nil {
		return "", fmt.Errorf("找不到 %s", p.bin)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.bin, p.args...)
	// 强制英文输出：apt-cache/dnf 在中文 locale 下会把 "Candidate:" 本地化，
	// 正则匹配不到就会误判成"探测不到源版本"。
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s 查询失败: %v", p.bin, err)
	}
	m := p.re.FindStringSubmatch(string(out))
	if m == nil {
		return "", fmt.Errorf("%s 输出里没有版本信息", p.bin)
	}
	return strings.TrimSpace(m[1]), nil
}
