// lmd.go 负责 Linux Malware Detect（LMD 2.x）签名库的探测、更新与 ClamAV 联动。
//
// 定位：LMD 的 rfxn 规则集比 ClamAV 官方库更关注"托管环境里的 webshell/后门"，
// 但它本身不常驻扫描。我们的做法是：用 maldet 更新签名 → 把签名软链进
// clamd 的病毒库目录 → 重载 clamd，让一次 ClamAV 扫描同时带上 LMD 规则。
//
// 边界：
//   - 只写 LMD 自己的签名目录与 clamd 病毒库目录下的 lmd_* 软链，不动别的文件。
//   - 每一步失败都要说清是"网络不通、maldet 不存在、签名校验失败、链接失败、
//     重载失败"里的哪一种，不能笼统报"更新失败"。
package av

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// 以下变量便于单测注入。
var (
	lmdBinaryPaths = []string{"/usr/local/maldetect/maldet", "maldet"}
	lmdSigDir      = "/usr/local/maldetect/sigs"
	clamavDBDir    = "/var/lib/clamav"
	lmdRun         = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, name, args...).CombinedOutput()
	}
)

// LMDStatus 是给管理台看的 LMD 体检结果。
type LMDStatus struct {
	Available bool   `json:"available"`
	Bin       string `json:"bin,omitempty"`
	Version   string `json:"version,omitempty"`
	SigDir    string `json:"sig_dir,omitempty"`
	// SigFiles / SigEntries：签名文件数与签名条数（按行统计）。
	SigFiles   int       `json:"sig_files"`
	SigEntries int       `json:"sig_entries"`
	LastUpdate time.Time `json:"last_update,omitempty"`
	// ClamDir 是签名被链接进的 ClamAV 病毒库目录。
	ClamDir string `json:"clam_dir,omitempty"`
	// Linked 是 clamd 目录下 lmd_* 软链数量；Loaded=false 表示还没生效（要重载）。
	Linked  int    `json:"linked"`
	Message string `json:"message,omitempty"`
}

// LMDUpdateResult 是一次签名更新的结果。
type LMDUpdateResult struct {
	OK         bool   `json:"ok"`
	ErrorKind  string `json:"error_kind,omitempty"` // not_installed|network|verify|link|reload|unknown
	Error      string `json:"error,omitempty"`
	Linked     int    `json:"linked"`
	Reloaded   bool   `json:"reloaded"`
	ReloadHint string `json:"reload_hint,omitempty"`
	Output     string `json:"output,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	SigFiles   int    `json:"sig_files"`
	SigEntries int    `json:"sig_entries"`
}

// DetectLMD 探测本机 LMD。返回的结构总会填 Message，界面直接展示。
func DetectLMD() LMDStatus {
	st := LMDStatus{SigDir: lmdSigDir, ClamDir: clamavDatabaseDir()}
	for _, p := range lmdBinaryPaths {
		if !strings.Contains(p, "/") {
			lp, err := exec.LookPath(p)
			if err != nil {
				continue
			}
			p = lp
		} else if _, err := os.Stat(p); err != nil {
			continue
		}
		st.Available = true
		st.Bin = p
		break
	}
	if !st.Available {
		st.Message = "未安装 LMD（Linux Malware Detect）：需要 maldet 2.x 才能更新并加载 rfxn 特征库；" +
			"不安装不影响 ClamAV/YARA 扫描"
		return st
	}
	st.Version = lmdVersion(st.Bin)
	st.SigFiles, st.SigEntries, st.LastUpdate = scanLMDSigs(st.SigDir)
	st.Linked = countLMDLinks(st.ClamDir)
	switch {
	case st.SigFiles == 0:
		st.Message = "已安装 LMD，但签名目录为空：先点「更新 LMD 签名」（maldet --update-sigs）"
	case st.Linked == 0:
		st.Message = "签名已就绪，但还没链接进 ClamAV 病毒库：点「更新 LMD 签名」会顺带建立链接并重载 clamd"
	default:
		st.Message = fmt.Sprintf("已加载 %d 个签名文件（%d 条）到 ClamAV", st.Linked, st.SigEntries)
	}
	return st
}

func lmdVersion(bin string) string {
	out, err := lmdRun(context.Background(), bin, "--version")
	if err != nil {
		return ""
	}
	// 典型输出：Linux Malware Detect v2.1.3 (C) 2002-2023, R-fx Networks
	for _, field := range strings.Fields(string(out)) {
		if strings.HasPrefix(field, "v") && len(field) > 1 && field[1] >= '0' && field[1] <= '9' {
			return strings.TrimPrefix(field, "v")
		}
	}
	return strings.TrimSpace(firstLine(string(out)))
}

// scanLMDSigs 统计签名文件数、签名字节行数（.ndb/.hdb/.ldb 一行一条）与最近更新时间。
func scanLMDSigs(dir string) (files, entries int, last time.Time) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0, 0, time.Time{}
	}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		switch ext {
		case ".ndb", ".hdb", ".ldb", ".mdb", ".cdb":
		default:
			continue
		}
		files++
		if info, err := e.Info(); err == nil && info.ModTime().After(last) {
			last = info.ModTime()
		}
		entries += countSigLines(filepath.Join(dir, e.Name()))
	}
	return files, entries, last
}

func countSigLines(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		n++
	}
	return n
}

func clamavDatabaseDir() string {
	if st := Status(); st.DatabaseDir != "" {
		return st.DatabaseDir
	}
	return clamavDBDir
}

func countLMDLinks(dir string) int {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range ents {
		name := e.Name()
		// 既算我们自己建的 lmd_* 软链，也算 maldet 安装时直接放进病毒库目录的
		// rfxn.* / lmd.* 文件（LMD 1.6.6 的 install.sh 会这么做）。
		if strings.HasPrefix(name, "lmd_") || isLMDSigName(name) {
			n++
		}
	}
	return n
}

// isLMDSigName 判断是否是 LMD 的签名文件名（rfxn.hdb / rfxn.ndb / lmd.user.ndb ...）。
func isLMDSigName(name string) bool {
	base := strings.ToLower(name)
	if !strings.HasSuffix(base, ".ndb") && !strings.HasSuffix(base, ".hdb") &&
		!strings.HasSuffix(base, ".ldb") && !strings.HasSuffix(base, ".mdb") && !strings.HasSuffix(base, ".cdb") {
		return false
	}
	return strings.HasPrefix(base, "rfxn.") || strings.HasPrefix(base, "lmd.") || strings.HasPrefix(base, "lmd_")
}

// UpdateLMD 更新签名、建立 ClamAV 链接并重载 clamd。
//
// 顺序刻意固定：更新 → 校验文件 → 建链接 → 重载。任一步失败都返回具体原因，
// 并且不谎报 OK（链接失败时 Linked=0、重载失败时 Reloaded=false）。
func UpdateLMD(ctx context.Context, timeout time.Duration) LMDUpdateResult {
	start := time.Now()
	res := LMDUpdateResult{}
	finish := func() LMDUpdateResult {
		res.DurationMS = time.Since(start).Milliseconds()
		return res
	}
	st := DetectLMD()
	if !st.Available {
		res.ErrorKind = "not_installed"
		res.Error = "未安装 LMD（找不到 /usr/local/maldetect/maldet）：请先安装 maldet 2.x 再来更新签名"
		return finish()
	}
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := lmdRun(cctx, st.Bin, "--update-sigs")
	text := string(out)
	res.Output = boundedEngineOutput(text)
	if err != nil {
		res.ErrorKind, res.Error = classifyLMDUpdate(text, err)
		return finish()
	}
	if kind, msg := classifyLMDUpdate(text, nil); kind != "" {
		res.ErrorKind, res.Error = kind, msg
		return finish()
	}

	files, entries, _ := scanLMDSigs(st.SigDir)
	res.SigFiles, res.SigEntries = files, entries
	if files == 0 {
		res.ErrorKind = "verify"
		res.Error = "maldet 退出码为 0，但签名目录 " + st.SigDir + " 里没有签名文件（可能是镜像源返回了空包，或权限不足）"
		return finish()
	}

	linked, lerrs := LinkLMDSigs(st.SigDir, clamavDatabaseDir())
	res.Linked = linked
	if len(lerrs) > 0 {
		res.ErrorKind = "link"
		res.Error = "签名已更新，但链接到 " + clamavDatabaseDir() + " 失败：" + strings.Join(dedupeMessages(lerrs), "; ")
		return finish()
	}
	ok, hint := ReloadClamd()
	res.Reloaded = ok
	res.ReloadHint = hint
	if !ok {
		res.ErrorKind = "reload"
		res.Error = "签名已更新并链接（" + fmt.Sprint(linked) + " 个），但重载 clamd 失败：" + hint +
			"；clamd 不会加载新签名，需要手动重载"
		return finish()
	}
	res.OK = true
	return finish()
}

// classifyLMDUpdate 把 maldet 输出归类成用户能行动的原因。
func classifyLMDUpdate(out string, err error) (kind, msg string) {
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "could not resolve host"), strings.Contains(low, "name resolution"),
		strings.Contains(low, "network is unreachable"), strings.Contains(low, "connection timed out"),
		strings.Contains(low, "connection refused"), strings.Contains(low, "failed to connect"):
		return "network", "无法连接 LMD 签名源（网络不通或被墙）：请检查出网/代理后重试"
	case strings.Contains(low, "md5"), strings.Contains(low, "checksum"),
		strings.Contains(low, "signature verification"), strings.Contains(low, "invalid signature"):
		return "verify", "LMD 签名校验失败（下载内容与签名清单不一致）：稍后重试，或检查是否被中间代理篡改"
	case err != nil:
		return "unknown", fmt.Sprintf("maldet --update-sigs 失败：%v：%s", err, summarizeEngineOutput(out))
	}
	return "", ""
}

// LinkLMDSigs 在 clamd 病毒库目录下为 LMD 签名建 lmd_* 软链。
// 只处理 ClamAV 支持的扩展名，已存在的同名链接会被覆盖（幂等）。
func LinkLMDSigs(sigDir, clamDir string) (int, []string) {
	ents, err := os.ReadDir(sigDir)
	if err != nil {
		return 0, []string{"读取签名目录失败: " + err.Error()}
	}
	if err := os.MkdirAll(clamDir, 0o755); err != nil {
		return 0, []string{"病毒库目录不可写: " + err.Error()}
	}
	linked := 0
	var errs []string
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		switch ext {
		case ".ndb", ".hdb", ".ldb", ".mdb", ".cdb":
		default:
			continue
		}
		src := filepath.Join(sigDir, e.Name())
		// maldet 的 install.sh 可能已经把签名直接放进病毒库目录：同名同大小视为已加载，
		// 不再额外建软链（避免 clamd 重复加载同一份签名）。
		if sameSigAlreadyLoaded(src, filepath.Join(clamDir, e.Name())) {
			linked++
			continue
		}
		dst := filepath.Join(clamDir, "lmd_"+e.Name())
		_ = os.Remove(dst)
		if err := os.Symlink(src, dst); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", dst, err))
			continue
		}
		linked++
	}
	if linked == 0 && len(errs) == 0 {
		errs = append(errs, "签名目录里没有 ClamAV 可加载的 .ndb/.hdb/.ldb 文件")
	}
	return linked, errs
}

// sameSigAlreadyLoaded 判断病毒库目录里是否已有同一份签名（同名 + 同大小）。
func sameSigAlreadyLoaded(src, dst string) bool {
	a, err := os.Stat(src)
	if err != nil {
		return false
	}
	b, err := os.Stat(dst)
	if err != nil {
		return false
	}
	return a.Size() == b.Size()
}

// ReloadClamd 让 clamd 重新读取病毒库。返回是否成功与给用户的提示。
//
// 先走 clamdscan --reload（最快，不断扫描）；某些环境下 clamd 会回
// "COMMAND UNAVAILABLE"（例如以非守护方式启动），此时退到 systemd 重载/重启。
func ReloadClamd() (bool, string) {
	var attempts []string
	for _, bin := range clamdReloadBins() {
		args := []string{"--reload"}
		if conf := clamdConfForReload(); conf != "" {
			args = append(args, "--config-file="+conf)
		}
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err == nil {
			return true, "已通过 " + bin + " --reload 重载"
		}
		attempts = append(attempts, fmt.Sprintf("%s --reload: %s", bin, summarizeEngineOutput(string(out))))
	}
	for _, unit := range []string{"clamav-daemon", "clamd@scan", "clamd"} {
		out, err := exec.Command("systemctl", "reload-or-restart", unit).CombinedOutput()
		if err == nil {
			return true, "已通过 systemctl reload-or-restart " + unit + " 重载"
		}
		msg := summarizeEngineOutput(string(out))
		if strings.Contains(msg, "not found") || strings.Contains(msg, "not loaded") {
			continue
		}
		attempts = append(attempts, fmt.Sprintf("systemctl reload-or-restart %s: %s", unit, msg))
	}
	if len(attempts) == 0 {
		return false, "找不到 clamdscan，也没有可重载的 clamd systemd 单元"
	}
	return false, strings.Join(dedupeMessages(attempts), "；") + "；请手动重启 clamd（systemctl restart clamav-daemon）后生效"
}

// clamdReloadBins 返回可用于 --reload 的 clamdscan 路径（源码版优先）。
func clamdReloadBins() []string {
	var out []string
	if p, ok := sourceBinary("clamdscan"); ok {
		out = append(out, p)
	}
	if p, err := exec.LookPath("clamdscan"); err == nil && !containsString(out, p) {
		out = append(out, p)
	}
	return out
}

// clamdConfForReload 找一个能读到 LocalSocket 的 clamd.conf；找不到就让 clamdscan 用默认值。
func clamdConfForReload() string {
	if conf := sourceClamdConf(); conf != "" {
		return conf
	}
	for _, p := range []string{"/etc/clamav/clamd.conf", "/etc/clamd.conf", "/etc/clamd.d/scan.conf"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// LMDSigSummary 返回排序后的签名文件列表（状态页展开用）。
func LMDSigSummary(dir string) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "lmd") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}
