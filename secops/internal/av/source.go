// source.go 实现 secops av install --from-source：发行版包太旧、官方二进制又装不上时，
// 从源码构建 ClamAV 1.4.x 到 /opt/clamav。
//
// 边界（刻意保守）：
//   - 只在显式 --from-source 时执行，不卸载发行版 ClamAV，也不改它的配置；
//   - 动手前先查磁盘与编译依赖，缺什么就报什么，不把半成品当成功；
//   - 下载走镜像并做 SHA256 + gzip 完整性校验，避免 GitHub 直连拿到损坏包；
//   - 安装后生成最小 clamd/freshclam 配置与独立 systemd 单元，并真扫一次 EICAR。
package av

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"secops/internal/pkgmgr"
)

const (
	// DefaultSourceVersion 是默认从源码构建的 ClamAV 版本。
	DefaultSourceVersion = "1.4.7"
	// SourceInstallPrefix 是源码安装前缀；与发行版包（/usr）隔离。
	SourceInstallPrefix = "/opt/clamav"
	// sourceMinFreeBytes 是源码构建前要求的最小可用磁盘（源码 + 编译产物 + 安装 + 病毒库）。
	sourceMinFreeBytes int64 = 6 << 30
	// sourceUnitName 是源码版 clamd 的 systemd 单元名。
	sourceUnitName = "clamav-src-clamd.service"
	// sourceDefaultWaitSeconds 是源码安装等待病毒库的默认秒数（首次约 108 MB / 18 分钟）。
	sourceDefaultWaitSeconds = 1800
	// eicarTestString 是 EICAR 标准测试串，安装后用它验证扫描链路。
	eicarTestString = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`
)

var (
	// sourceMinTarballBytes 是源码包的最小合理大小，防止把错误页/半截包当源码。
	sourceMinTarballBytes int64 = 10 << 20
	sourcePrefix                = SourceInstallPrefix
	sourceVersion               = DefaultSourceVersion
	// sourceSHA256 是 clamav-1.4.7.tar.gz 的 SHA256（2026-12-11 实测值）。
	sourceSHA256    = "3f93bf28b193677d09427a19602bf07af30629edbce93fd7f92b92a64e75c027"
	sourceLookPath  = exec.LookPath
	sourceFreeBytes = freeBytesAt
	// sourceMinRust 是能读懂 Cargo.lock v4 的最低 Rust 版本；Ubuntu 20.04 的 rustc 1.75 会失败。
	sourceMinRust = ClamVersion{Major: 1, Minor: 80}
	// rustupDistServer 是 Rust 工具链镜像；rsproxy.cn 在国内比 static.rust-lang.org 稳定。
	rustupDistServer = "https://rsproxy.cn"
)

// sourceVersionValue 返回本次要构建的版本（可用环境变量覆盖，便于后续升级）。
func sourceVersionValue() string {
	if v := strings.TrimSpace(os.Getenv("SECOPS_CLAMAV_SOURCE_VERSION")); v != "" {
		return v
	}
	return sourceVersion
}

// sourceExpectedSHA 返回源码包的期望 SHA256；自定义版本未提供哈希时为空（仍会做 gzip 校验）。
func sourceExpectedSHA(ver string) string {
	if v := strings.TrimSpace(os.Getenv("SECOPS_CLAMAV_SOURCE_SHA256")); v != "" {
		return strings.ToLower(v)
	}
	if ver == DefaultSourceVersion {
		return sourceSHA256
	}
	return ""
}

// sourceTarballURLs 返回源码包候选地址：优先国内 GitHub 镜像，最后才直连。
func sourceTarballURLs(ver string) []string {
	if v := strings.TrimSpace(os.Getenv("SECOPS_CLAMAV_SOURCE_URL")); v != "" {
		var out []string
		for _, u := range strings.Split(v, ",") {
			if u = strings.TrimSpace(u); u != "" {
				out = append(out, u)
			}
		}
		return out
	}
	rel := "https://github.com/Cisco-Talos/clamav/releases/download/clamav-" + ver + "/clamav-" + ver + ".tar.gz"
	return []string{
		"https://ghfast.top/" + rel,
		"https://gh-proxy.com/" + rel,
		"https://github.moeyy.xyz/" + rel,
		rel,
	}
}

// sourceClamdConf 返回源码版 clamd.conf 路径；不存在时返回空。
func sourceClamdConf() string {
	p := filepath.Join(sourcePrefix, "etc", "clamd.conf")
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p
	}
	return ""
}

// sourceBinary 在源码安装前缀里找可执行文件（不在默认 PATH 里）。
func sourceBinary(name string) (string, bool) {
	p := filepath.Join(sourcePrefix, "bin", name)
	st, err := os.Stat(p)
	if err != nil || st.IsDir() || st.Mode()&0o111 == 0 {
		return "", false
	}
	return p, true
}

type sourceJob struct {
	version     string
	family      string
	buildRoot   string
	tarball     string
	srcDir      string
	buildDir    string
	rustupHome  string
	cargoHome   string
	rustBin     string
	waitSeconds int
}

func newSourceJob(family string, opt InstallOptions) *sourceJob {
	ver := sourceVersionValue()
	root := strings.TrimSpace(os.Getenv("SECOPS_CLAMAV_BUILD_DIR"))
	if root == "" {
		root = "/var/tmp/secops-clamav-build"
	}
	wait := opt.WaitSeconds
	if wait <= 0 {
		wait = sourceDefaultWaitSeconds
	}
	return &sourceJob{
		version:     ver,
		family:      family,
		buildRoot:   root,
		tarball:     filepath.Join(root, "clamav-"+ver+".tar.gz"),
		srcDir:      filepath.Join(root, "clamav-"+ver),
		buildDir:    filepath.Join(root, "clamav-"+ver, "build"),
		rustupHome:  filepath.Join(sourcePrefix, "rustup"),
		cargoHome:   filepath.Join(sourcePrefix, "cargo"),
		rustBin:     filepath.Join(sourcePrefix, "cargo", "bin"),
		waitSeconds: wait,
	}
}

// sourceStep 是源码安装的一步：Cmd 仅用于 dry-run 预览，真正执行走 Run。
type sourceStep struct {
	Name          string
	Cmd           []string
	Run           func() (string, error)
	IgnoreFailure bool
	Unit          string
}

// installFromSource 执行源码安装，并复用与包安装一致的安装前后版本探测口径。
func installFromSource(plan InstallPlan, opt InstallOptions) InstallResult {
	j := newSourceJob(plan.Family, opt)
	res := InstallResult{
		Distro: plan.Distro, Family: plan.Family, DryRun: opt.DryRun,
		Recommended: RecommendedSeries, FromSource: true, SourceVersion: j.version,
	}
	res.Notes = append(res.Notes,
		"源码安装模式：不卸载发行版 ClamAV，安装到 "+sourcePrefix+"，secops 探测时优先使用源码版 clamdscan。",
		"编译约 4 分钟（4 核），安装目录约 132 MiB，编译峰值内存约 2 GiB；首次病毒库约 108 MiB。")
	res.DatabaseReady = databaseReady()
	if opt.NoService {
		res.Notes = append(res.Notes, "--no-service 对源码安装不生效：EICAR 验证依赖本地 clamd；如只需构建，请在安装后手工停用 clamav-src-clamd。")
	}
	if opt.Upgrade {
		res.Notes = append(res.Notes, "--upgrade 对源码安装不适用：源码版装在 "+sourcePrefix+"，不会卸载发行版 ClamAV。")
	}

	// 安装前探测：源码安装不因旧版本阻塞，但要把现状说清楚。
	if preVer, preRaw, err := detectInstalledVersion(); err == nil {
		res.PreVersion = preRaw
		res.PreVersionState = preVer.Judgement()
		if preVer.IsRecommended() {
			res.Notes = append(res.Notes, fmt.Sprintf("检测到现有 ClamAV %s（%s）；--from-source 仍会另装一套到 %s。",
				preVer.String(), preVer.Judgement(), sourcePrefix))
		} else {
			res.Notes = append(res.Notes, fmt.Sprintf("检测到现有 ClamAV %s（%s），将用源码版 1.4.x 替代扫描链路。",
				preVer.String(), preVer.Judgement()))
		}
	}

	steps := j.steps()
	if opt.DryRun {
		for _, s := range steps {
			res.Steps = append(res.Steps, StepResult{Name: s.Name, Status: "planned", Cmd: s.Cmd})
		}
		res.Notes = append(res.Notes, "dry-run：真正执行前会检查 root、磁盘（≥ 6 GiB）、编译依赖与 Rust 版本；任一步失败都会停止并如实报错。")
		return res
	}

	if os.Geteuid() != 0 {
		res.Error = "需要 root 权限：请用 sudo secops av install --from-source 运行"
		return res
	}

	for _, s := range steps {
		if opt.Progress != nil {
			opt.Progress(s.Name)
		}
		r := StepResult{Name: s.Name, Cmd: s.Cmd}
		out, err := s.Run()
		r.Output = clampOutput(out)
		if err != nil {
			r.Error = err.Error()
			if s.IgnoreFailure {
				r.Status = "ignored"
			} else {
				r.Status = "error"
				res.Steps = append(res.Steps, r)
				res.Error = fmt.Sprintf("%s 失败: %v", s.Name, err)
				res.DatabaseReady = databaseReady()
				return res
			}
		} else if s.Unit != "" && !serviceActive(s.Unit) {
			r.Error = "systemd 单元未处于 active：" + s.Unit
			r.Status = "error"
			res.Steps = append(res.Steps, r)
			res.Error = fmt.Sprintf("%s 失败: %s", s.Name, r.Error)
			res.DatabaseReady = databaseReady()
			return res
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
		res.Notes = append(res.Notes, "源码安装后仍未找到 clamdscan/clamscan："+err.Error())
	}
	if postVer, postRaw, err := detectInstalledVersion(); err == nil {
		res.PostVersion = postRaw
		res.PostVersionState = postVer.Judgement()
		res.Version = postRaw
		if !postVer.IsRecommended() && res.Error == "" {
			res.Error = fmt.Sprintf("源码安装完成，但探测到的版本是 %s（%s），低于上游推荐 %s。",
				postVer.String(), postVer.Judgement(), RecommendedSeries)
		}
	} else if res.Engine == "" && res.Error == "" {
		res.Error = "源码安装后未探测到 ClamAV 版本：" + err.Error()
	}
	return res
}

// steps 返回源码安装的完整步骤（顺序即执行顺序）。
func (j *sourceJob) steps() []sourceStep {
	urls := sourceTarballURLs(j.version)
	firstURL := ""
	if len(urls) > 0 {
		firstURL = urls[0]
	}
	return []sourceStep{
		{Name: "检查磁盘可用空间（≥ 6 GiB）", Cmd: []string{"df", "-h", j.buildRoot}, Run: j.checkDisk},
		{Name: "检查并安装编译依赖", Cmd: j.depInstallPreview(), Run: j.ensureDeps},
		{Name: "准备 Rust 工具链（rustup + rsproxy 镜像）",
			Cmd: []string{"rustup-init", "-y", "--profile", "minimal", "--default-toolchain", "stable"}, Run: j.ensureRust},
		{Name: "下载 ClamAV " + j.version + " 源码包（镜像回退 + SHA256/gzip 校验）",
			Cmd: []string{"curl", "-fL", "-o", j.tarball, firstURL}, Run: j.download},
		{Name: "解压源码包", Cmd: []string{"tar", "-xzf", j.tarball, "-C", j.buildRoot}, Run: j.extract},
		{Name: "cmake 配置（Release，前缀 " + sourcePrefix + "）",
			Cmd: append([]string{"cmake"}, j.cmakeConfigureArgs()...), Run: j.configure},
		{Name: "编译（cmake --build，约 4 分钟）",
			Cmd: []string{"cmake", "--build", j.buildDir, "--parallel", strconv.Itoa(runtime.NumCPU())}, Run: j.build},
		{Name: "安装到 " + sourcePrefix, Cmd: []string{"cmake", "--install", j.buildDir}, Run: j.install},
		{Name: "配置 clamd / freshclam（用户、目录、socket）", Cmd: []string{"write", j.clamdConfPath()}, Run: j.configureRuntime},
		{Name: "下载/更新病毒库（freshclam）",
			Cmd: []string{filepath.Join(sourcePrefix, "bin", "freshclam"), "--config-file=" + j.freshclamConfPath(), "--quiet"},
			Run: j.freshclam},
		{Name: "启动源码版 clamd", Cmd: []string{"systemctl", "enable", "--now", sourceUnitName},
			Run: j.startClamd, Unit: sourceUnitName},
		{Name: "EICAR 扫描验证（必须命中）",
			Cmd: []string{filepath.Join(sourcePrefix, "bin", "clamdscan"), "--config-file=" + j.clamdConfPath(), "<临时 EICAR 文件>"},
			Run: j.verifyEICAR},
		{Name: "清理构建目录", IgnoreFailure: true, Cmd: []string{"rm", "-rf", j.buildRoot}, Run: j.cleanup},
	}
}

func (j *sourceJob) clamdConfPath() string { return filepath.Join(sourcePrefix, "etc", "clamd.conf") }
func (j *sourceJob) freshclamConfPath() string {
	return filepath.Join(sourcePrefix, "etc", "freshclam.conf")
}

// run 运行外部命令，统一做超时与输出合并。
func (j *sourceJob) run(timeout time.Duration, env []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("命令超时（%s）: %s %s", timeout, name, strings.Join(args, " "))
	}
	return string(out), err
}

func (j *sourceJob) checkDisk() (string, error) {
	if err := os.MkdirAll(j.buildRoot, 0o700); err != nil {
		return "", fmt.Errorf("创建构建目录 %s 失败: %w", j.buildRoot, err)
	}
	free, err := sourceFreeBytes(j.buildRoot)
	if err != nil {
		return "", fmt.Errorf("无法读取 %s 所在分区的可用空间: %w", j.buildRoot, err)
	}
	if free < sourceMinFreeBytes {
		return "", fmt.Errorf("磁盘空间不足：%s 所在分区仅剩 %.1f GiB，源码构建至少需要 %.0f GiB（源码约 400 MiB + 编译产物约 1.5 GiB + 安装 132 MiB + 病毒库 108 MiB）；请清理磁盘或用 SECOPS_CLAMAV_BUILD_DIR 指定更大分区",
			j.buildRoot, float64(free)/(1<<30), float64(sourceMinFreeBytes)/(1<<30))
	}
	return fmt.Sprintf("%s 可用 %.1f GiB（要求 ≥ %.0f GiB）", j.buildRoot,
		float64(free)/(1<<30), float64(sourceMinFreeBytes)/(1<<30)), nil
}

// 编译工具与各家族对应的开发包（ClamAV 1.4.x 官方依赖）。
var sourceBuildCommands = []string{"cmake", "make", "gcc", "g++", "pkg-config", "tar", "gzip", "curl"}

var sourceBuildPackages = map[string][]string{
	"debian": {"build-essential", "cmake", "pkg-config", "libssl-dev", "libbz2-dev",
		"libxml2-dev", "libjson-c-dev", "libpcre2-dev", "libmspack-dev", "zlib1g-dev",
		"libncurses-dev", "libcurl4-openssl-dev"},
	"rhel": {"gcc", "gcc-c++", "make", "cmake", "pkgconf", "openssl-devel", "bzip2-devel",
		"libxml2-devel", "json-c-devel", "pcre2-devel", "libmspack-devel", "zlib-devel",
		"ncurses-devel", "libcurl-devel"},
	"fedora": {"gcc", "gcc-c++", "make", "cmake", "pkgconf", "openssl-devel", "bzip2-devel",
		"libxml2-devel", "json-c-devel", "pcre2-devel", "libmspack-devel", "zlib-devel",
		"ncurses-devel", "libcurl-devel"},
	"suse": {"gcc", "gcc-c++", "make", "cmake", "pkg-config", "libopenssl-devel", "libbz2-devel",
		"libxml2-devel", "json-c-devel", "libpcre2-devel", "libmspack-devel", "zlib-devel",
		"ncurses-devel", "libcurl-devel"},
	"arch": {"base-devel", "cmake", "pkgconf", "openssl", "bzip2", "libxml2", "json-c",
		"pcre2", "libmspack", "zlib", "ncurses", "curl"},
	"alpine": {"build-base", "cmake", "pkgconf", "openssl-dev", "bzip2-dev", "libxml2-dev",
		"json-c-dev", "pcre2-dev", "mspack-dev", "zlib-dev", "ncurses-dev", "curl-dev"},
}

func (j *sourceJob) depInstallCmd() []string {
	pkgs := sourceBuildPackages[j.family]
	switch j.family {
	case "debian":
		return pkgmgr.AptInstall(pkgs...)
	case "rhel", "fedora":
		return append([]string{"dnf", "install", "-y"}, pkgs...)
	case "suse":
		return append([]string{"zypper", "--non-interactive", "install"}, pkgs...)
	case "arch":
		return append([]string{"pacman", "-Sy", "--noconfirm"}, pkgs...)
	case "alpine":
		return append([]string{"apk", "add", "--no-cache"}, pkgs...)
	}
	return nil
}

func (j *sourceJob) depInstallPreview() []string {
	if cmd := j.depInstallCmd(); len(cmd) > 0 {
		return cmd
	}
	return []string{"手工安装", "cmake", "make", "g++", "pkg-config", "ClamAV 依赖开发包"}
}

// missingCommands 返回 PATH 中找不到的命令；抽成函数便于单测。
func missingCommands(cmds []string) []string {
	var missing []string
	for _, name := range cmds {
		if _, err := sourceLookPath(name); err != nil {
			missing = append(missing, name)
		}
	}
	return missing
}

func (j *sourceJob) ensureDeps() (string, error) {
	missing := missingCommands(sourceBuildCommands)
	if len(missing) == 0 {
		return "编译工具齐全: " + strings.Join(sourceBuildCommands, " "), nil
	}
	cmd := j.depInstallCmd()
	if len(cmd) == 0 {
		return "", fmt.Errorf("缺少编译工具 %s，且没有 %q 家族的依赖安装清单；请手工安装 cmake/make/g++/pkg-config 及 ClamAV 开发包后重试",
			strings.Join(missing, " "), j.family)
	}
	var log strings.Builder
	if j.family == "debian" {
		update := pkgmgr.AptUpdate()
		out, _ := j.run(10*time.Minute, []string{"DEBIAN_FRONTEND=noninteractive"}, update[0], update[1:]...)
		log.WriteString(out)
	}
	out, err := j.run(20*time.Minute, []string{"DEBIAN_FRONTEND=noninteractive"}, cmd[0], cmd[1:]...)
	log.WriteString(out)
	if err != nil {
		return log.String(), fmt.Errorf("安装编译依赖失败（%s）: %v", strings.Join(cmd, " "), err)
	}
	if still := missingCommands(sourceBuildCommands); len(still) > 0 {
		return log.String(), fmt.Errorf("依赖安装后仍缺少 %s；请手工安装后重试", strings.Join(still, " "))
	}
	return log.String(), nil
}

// rustVersionAt 读取指定 rustc 的版本；env 用于让 rustup 代理找到自己的 RUSTUP_HOME。
func rustVersionAt(p string, env []string) (ClamVersion, string, error) {
	cmd := exec.Command(p, "--version")
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil && text == "" {
		return ClamVersion{}, "", err
	}
	v, ok := ParseClamVersion(text)
	if !ok {
		return ClamVersion{}, firstLine(text), fmt.Errorf("无法解析 rustc 版本: %q", firstLine(text))
	}
	return v, firstLine(text), nil
}

func (j *sourceJob) rustEnv() []string {
	return []string{"RUSTUP_HOME=" + j.rustupHome, "CARGO_HOME=" + j.cargoHome}
}

func (j *sourceJob) rustVersion() (ClamVersion, string, error) {
	env := j.rustEnv()
	p := filepath.Join(j.rustBin, "rustc")
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return rustVersionAt(p, env)
	}
	p, err := sourceLookPath("rustc")
	if err != nil {
		return ClamVersion{}, "", err
	}
	// 系统 rustc 不需要 rustup 环境；带上也无害（rustup 代理会优先看 RUSTUP_HOME）。
	return rustVersionAt(p, nil)
}

func rustupTriple() (string, error) {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64-unknown-linux-gnu", nil
	case "arm64":
		return "aarch64-unknown-linux-gnu", nil
	}
	return "", fmt.Errorf("暂不支持在 %s 架构上自动安装 Rust 工具链", runtime.GOARCH)
}

func (j *sourceJob) ensureRust() (string, error) {
	if v, raw, err := j.rustVersion(); err == nil && v.Compare(sourceMinRust) >= 0 {
		return "使用现有 Rust：" + raw, nil
	}
	triple, err := rustupTriple()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(j.buildRoot, 0o700); err != nil {
		return "", err
	}
	for _, d := range []string{j.rustupHome, j.cargoHome} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return "", err
		}
	}
	url := rustupDistServer + "/rustup/dist/" + triple + "/rustup-init"
	dst := filepath.Join(j.buildRoot, "rustup-init")
	out, err := j.run(10*time.Minute, nil, "curl", "-fL", "-sS", "--connect-timeout", "15",
		"--max-time", "600", "--retry", "2", "-o", dst, url)
	if err != nil {
		return out, fmt.Errorf("下载 rustup-init 失败（镜像 %s）: %v", url, err)
	}
	if err := os.Chmod(dst, 0o700); err != nil {
		return out, err
	}
	env := []string{
		"RUSTUP_DIST_SERVER=" + rustupDistServer,
		"RUSTUP_UPDATE_ROOT=" + rustupDistServer + "/rustup",
		"RUSTUP_HOME=" + j.rustupHome,
		"CARGO_HOME=" + j.cargoHome,
	}
	out2, err := j.run(20*time.Minute, env, dst, "-y", "--profile", "minimal",
		"--default-toolchain", "stable", "--no-modify-path")
	if err != nil {
		return out + out2, fmt.Errorf("rustup 安装 Rust 失败: %v", err)
	}
	v, raw, err := j.rustVersion()
	if err != nil {
		return out + out2 + raw, fmt.Errorf("rustup 安装后仍找不到 rustc: %v", err)
	}
	if v.Compare(sourceMinRust) < 0 {
		return out + out2 + raw, fmt.Errorf("rustc 版本过低（%s，要求 ≥ %s）", raw, sourceMinRust.String())
	}
	return out + out2 + "已安装 " + raw + "（RUSTUP_HOME=" + j.rustupHome + "）", nil
}

// verifySourceTarball 校验源码包：大小、SHA256（有期望值时）、gzip 完整性。
func verifySourceTarball(path, wantSHA string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Size() < sourceMinTarballBytes {
		return fmt.Errorf("文件过小（%d 字节），不像 ClamAV 源码包", st.Size())
	}
	if wantSHA != "" {
		got, err := FileSHA256(path)
		if err != nil {
			return fmt.Errorf("计算 SHA256 失败: %w", err)
		}
		if !strings.EqualFold(got, wantSHA) {
			return fmt.Errorf("SHA256 不匹配：期望 %s，实际 %s", wantSHA, got)
		}
	}
	if out, err := exec.Command("gzip", "-t", path).CombinedOutput(); err != nil {
		return fmt.Errorf("gzip 完整性校验失败: %v: %s", err, firstLine(string(out)))
	}
	return nil
}

func (j *sourceJob) download() (string, error) {
	urls := sourceTarballURLs(j.version)
	want := sourceExpectedSHA(j.version)
	var logs []string
	for _, u := range urls {
		part := j.tarball + ".part"
		out, err := j.run(30*time.Minute, nil, "curl", "-fL", "-sS", "--connect-timeout", "15",
			"--max-time", "1800", "--retry", "2", "-o", part, u)
		if err != nil {
			os.Remove(part)
			logs = append(logs, fmt.Sprintf("%s: %v %s", u, err, firstLine(out)))
			continue
		}
		if err := verifySourceTarball(part, want); err != nil {
			os.Remove(part)
			logs = append(logs, fmt.Sprintf("%s: %v", u, err))
			continue
		}
		if err := os.Rename(part, j.tarball); err != nil {
			os.Remove(part)
			return "", err
		}
		st, _ := os.Stat(j.tarball)
		msg := fmt.Sprintf("已从 %s 下载 %s（%.1f MiB）", u, filepath.Base(j.tarball), float64(st.Size())/(1<<20))
		if want != "" {
			msg += "，SHA256 校验通过"
		}
		return msg, nil
	}
	return "", fmt.Errorf("源码包全部下载失败（已尝试 %d 个地址）：\n%s", len(urls), strings.Join(logs, "\n"))
}

func (j *sourceJob) extract() (string, error) {
	if err := os.RemoveAll(j.srcDir); err != nil {
		return "", err
	}
	out, err := j.run(10*time.Minute, nil, "tar", "-xzf", j.tarball, "-C", j.buildRoot)
	if err != nil {
		return out, fmt.Errorf("解压失败: %v", err)
	}
	if _, err := os.Stat(filepath.Join(j.srcDir, "CMakeLists.txt")); err != nil {
		return out, fmt.Errorf("解压后未找到 %s/CMakeLists.txt", j.srcDir)
	}
	return out + "源码目录：" + j.srcDir, nil
}

func (j *sourceJob) buildEnv() []string {
	path := os.Getenv("PATH")
	if st, err := os.Stat(filepath.Join(j.rustBin, "cargo")); err == nil && !st.IsDir() {
		path = j.rustBin + string(os.PathListSeparator) + path
	}
	return []string{"PATH=" + path, "CARGO_HOME=" + j.cargoHome, "RUSTUP_HOME=" + j.rustupHome}
}

func (j *sourceJob) cmakeConfigureArgs() []string {
	return []string{
		"-S", j.srcDir,
		"-B", j.buildDir,
		"-DCMAKE_BUILD_TYPE=Release",
		"-DCMAKE_INSTALL_PREFIX=" + sourcePrefix,
		"-DENABLE_TESTS=OFF",
		"-DENABLE_EXAMPLES=OFF",
		"-DENABLE_MILTER=OFF",
	}
}

func (j *sourceJob) configure() (string, error) {
	out, err := j.run(10*time.Minute, j.buildEnv(), "cmake", j.cmakeConfigureArgs()...)
	if err != nil {
		return out, fmt.Errorf("cmake 配置失败（常见原因：缺少 *-dev 头文件，见输出）: %v", err)
	}
	return out, nil
}

func (j *sourceJob) build() (string, error) {
	out, err := j.run(45*time.Minute, j.buildEnv(), "cmake", "--build", j.buildDir,
		"--parallel", strconv.Itoa(runtime.NumCPU()))
	if err != nil {
		return out, fmt.Errorf("编译失败: %v", err)
	}
	return out, nil
}

func (j *sourceJob) install() (string, error) {
	out, err := j.run(15*time.Minute, nil, "cmake", "--install", j.buildDir)
	if err != nil {
		return out, fmt.Errorf("安装到 %s 失败: %v", sourcePrefix, err)
	}
	if _, err := os.Stat(filepath.Join(sourcePrefix, "bin", "clamdscan")); err != nil {
		return out, fmt.Errorf("安装后未找到 %s/bin/clamdscan", sourcePrefix)
	}
	return out, nil
}

func clamdConfContent(ver, dbdir string) string {
	return fmt.Sprintf(`# 由 secops av install --from-source 生成（ClamAV %s）
LogFile /var/log/clamav/clamd-src.log
LogTime yes
LogFileMaxSize 50M
DatabaseDirectory %s
LocalSocket /run/clamav/clamd-src.ctl
LocalSocketMode 660
FixStaleSocket yes
PidFile /run/clamav/clamd-src.pid
Foreground yes
MaxThreads 4
MaxConnectionQueueLength 30
StreamMaxLength 100M
MaxScanSize 150M
MaxFileSize 100M
MaxRecursion 30
`, ver, dbdir)
}

func freshclamConfContent(dbdir string) string {
	return fmt.Sprintf(`# 由 secops av install --from-source 生成
DatabaseDirectory %s
UpdateLogFile /var/log/clamav/freshclam-src.log
LogTime yes
DatabaseOwner clamav
DatabaseMirror db.local.clamav.net
DatabaseMirror database.clamav.net
Checks 12
`, dbdir)
}

func clamdUnitContent(ver string) string {
	return fmt.Sprintf(`[Unit]
Description=ClamAV clamd %s (secops source build)
After=network.target

[Service]
Type=simple
User=clamav
Group=clamav
RuntimeDirectory=clamav
RuntimeDirectoryMode=0755
ExecStart=%s/sbin/clamd --config-file=%s/etc/clamd.conf
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`, ver, sourcePrefix, sourcePrefix)
}

// ensureClamavUser 创建 clamav 系统用户（已存在则幂等跳过）。
func ensureClamavUser() (string, error) {
	if exec.Command("getent", "passwd", "clamav").Run() == nil {
		return "clamav 用户已存在", nil
	}
	var log strings.Builder
	if exec.Command("getent", "group", "clamav").Run() != nil {
		out, err := runCommand(60*time.Second, nil, "groupadd", "--system", "clamav")
		log.WriteString(out)
		if err != nil {
			return log.String(), fmt.Errorf("创建 clamav 组失败: %v", err)
		}
	}
	out, err := runCommand(60*time.Second, nil, "useradd", "--system", "--no-create-home",
		"--home-dir", DatabaseDir(), "--shell", "/usr/sbin/nologin", "--gid", "clamav", "clamav")
	log.WriteString(out)
	if err != nil {
		return log.String(), fmt.Errorf("创建 clamav 用户失败: %v", err)
	}
	log.WriteString("已创建 clamav 系统用户")
	return log.String(), nil
}

func runCommand(timeout time.Duration, env []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("命令超时（%s）: %s", timeout, name)
	}
	return string(out), err
}

func systemdRunning() bool {
	st, err := os.Stat("/run/systemd/system")
	return err == nil && st.IsDir()
}

func unitKnown(unit string) bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	return exec.Command("systemctl", "cat", unit).Run() == nil
}

func (j *sourceJob) configureRuntime() (string, error) {
	var log strings.Builder
	if systemdRunning() {
		// 发行版 clamd 与源码版会抢同一个 socket/内存，先停掉；失败不致命。
		for _, unit := range []string{"clamav-daemon.socket", "clamav-daemon.service", "clamav-freshclam.service"} {
			if !unitKnown(unit) {
				continue
			}
			out, err := j.run(60*time.Second, nil, "systemctl", "disable", "--now", unit)
			log.WriteString(out)
			if err != nil {
				log.WriteString(fmt.Sprintf("停用 %s 失败（忽略）: %v\n", unit, err))
			}
		}
	}
	out, err := ensureClamavUser()
	log.WriteString(out)
	if err != nil {
		return log.String(), err
	}
	dbdir := DatabaseDir()
	for _, d := range []string{dbdir, "/var/log/clamav", "/run/clamav"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return log.String(), fmt.Errorf("创建目录 %s 失败: %w", d, err)
		}
	}
	out, err = j.run(2*time.Minute, nil, "chown", "-R", "clamav:clamav", dbdir, "/var/log/clamav", "/run/clamav")
	log.WriteString(out)
	if err != nil {
		return log.String(), fmt.Errorf("设置目录属主失败: %v", err)
	}
	files := map[string]string{
		j.clamdConfPath():     clamdConfContent(j.version, dbdir),
		j.freshclamConfPath(): freshclamConfContent(dbdir),
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return log.String(), fmt.Errorf("写入 %s 失败: %w", path, err)
		}
		log.WriteString("已写入 " + path + "\n")
	}
	if systemdRunning() {
		unitPath := filepath.Join("/etc/systemd/system", sourceUnitName)
		if err := os.WriteFile(unitPath, []byte(clamdUnitContent(j.version)), 0o644); err != nil {
			return log.String(), fmt.Errorf("写入 systemd 单元 %s 失败: %w", unitPath, err)
		}
		log.WriteString("已写入 " + unitPath + "\n")
	}
	return log.String(), nil
}

func (j *sourceJob) freshclam() (string, error) {
	bin := filepath.Join(sourcePrefix, "bin", "freshclam")
	out, err := j.run(time.Duration(j.waitSeconds)*time.Second, nil, bin,
		"--config-file="+j.freshclamConfPath(), "--quiet")
	if err != nil {
		if eol, hint := DiagnoseFreshclamFailure(out); eol {
			return out, fmt.Errorf("%s", hint)
		}
		return out, fmt.Errorf("freshclam 失败: %v", err)
	}
	if !databaseReady() {
		return out, fmt.Errorf("freshclam 退出码 0，但 %s 仍没有可用病毒库", DatabaseDir())
	}
	return out + "病毒库已就绪：" + databaseSummary(), nil
}

func databaseSummary() string {
	var parts []string
	for _, name := range []string{"main.cvd", "main.cld", "daily.cvd", "daily.cld"} {
		p := filepath.Join(DatabaseDir(), name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			parts = append(parts, fmt.Sprintf("%s %.1f MiB", name, float64(st.Size())/(1<<20)))
		}
	}
	return strings.Join(parts, ", ")
}

func (j *sourceJob) waitClamdReady(timeout time.Duration) error {
	sock := "/run/clamav/clamd-src.ctl"
	bin := filepath.Join(sourcePrefix, "bin", "clamdscan")
	deadline := time.Now().Add(timeout)
	var last string
	for {
		if st, err := os.Stat(sock); err == nil && st.Mode()&os.ModeSocket != 0 {
			out, err := exec.Command(bin, "--config-file="+j.clamdConfPath(), "--ping=3").CombinedOutput()
			if err == nil {
				return nil
			}
			last = strings.TrimSpace(string(out))
		}
		if time.Now().After(deadline) {
			if last == "" {
				last = "socket 未出现"
			}
			return fmt.Errorf("clamd 在 %s 内未就绪（%s）：%s", timeout, sock, firstLine(last))
		}
		time.Sleep(2 * time.Second)
	}
}

func (j *sourceJob) startClamd() (string, error) {
	clamdBin := filepath.Join(sourcePrefix, "sbin", "clamd")
	if !systemdRunning() {
		cmd := exec.Command(clamdBin, "--config-file="+j.clamdConfPath())
		if err := cmd.Start(); err != nil {
			return "", fmt.Errorf("无 systemd，直接启动 clamd 失败: %v", err)
		}
		if err := j.waitClamdReady(90 * time.Second); err != nil {
			return "", err
		}
		return fmt.Sprintf("非 systemd 环境：已在后台启动 clamd（pid %d）", cmd.Process.Pid), nil
	}
	pre, _ := j.run(60*time.Second, nil, "systemctl", "daemon-reload")
	out, err := j.run(2*time.Minute, nil, "systemctl", "enable", "--now", sourceUnitName)
	log := pre + out
	if err != nil {
		return log, fmt.Errorf("systemctl enable --now %s 失败: %v（journalctl -u %s 查看原因）",
			sourceUnitName, err, sourceUnitName)
	}
	if err := j.waitClamdReady(120 * time.Second); err != nil {
		return log, err
	}
	return log + "clamd 已 active（socket /run/clamav/clamd-src.ctl）", nil
}

func (j *sourceJob) verifyEICAR() (string, error) {
	eng, err := Detect()
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "secops-eicar-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "eicar.com")
	if err := os.WriteFile(file, []byte(eicarTestString), 0o644); err != nil {
		return "", err
	}
	hits, err := Scan(eng, file, 0)
	if err != nil {
		return "", fmt.Errorf("EICAR 扫描失败: %v", err)
	}
	if len(hits) == 0 {
		return "", fmt.Errorf("EICAR 验证未命中：%s 没有识别测试文件（clamd 未加载病毒库？）", eng.String())
	}
	return fmt.Sprintf("EICAR 命中 %s（%s）", hits[0].Signature, eng.String()), nil
}

func (j *sourceJob) cleanup() (string, error) {
	du, _ := j.run(2*time.Minute, nil, "du", "-sh", j.buildRoot)
	if err := os.RemoveAll(j.buildRoot); err != nil {
		return string(du), fmt.Errorf("清理 %s 失败: %w", j.buildRoot, err)
	}
	return string(du) + "已清理 " + j.buildRoot, nil
}
