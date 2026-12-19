// yara.go 是第二个扫描引擎：YARA webshell 规则。
//
// 定位：ClamAV 负责"已知恶意样本"，YARA 负责"行为特征"（一句话木马、上传器、
// 反弹 shell 这类变种多、签名容易漏的 webshell）。两者结果合并进同一套
// 处置/告警/审计链路，命中里用 Engine="yara" 区分。
//
// 边界：
//   - 只读扫描，不动文件；是否隔离由调用方（Execute）按统一策略决定。
//   - 规则编译失败必须报出具体文件与行号，不能只说"yara 失败了"。
//   - 没装 yara/yr 时按 scan_yara=auto 跳过，并用 EngineNote 说明少了哪把引擎。
package av

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed yara_rules/webshell.yar
var builtinYaraRules []byte

// YaraEngine 是一个可用的 YARA 引擎。
type YaraEngine struct {
	Bin     string
	Kind    string // yara（经典 CLI）| yara-x（yr）
	Version string
	// RuleFiles 是每次调用都要传入的规则文件（内置 + 自定义）。
	RuleFiles []string
}

// YaraStatus 是给管理台看的引擎体检结果。
type YaraStatus struct {
	Available    bool     `json:"available"`
	Kind         string   `json:"kind,omitempty"`
	Bin          string   `json:"bin,omitempty"`
	Version      string   `json:"version,omitempty"`
	BuiltinRules int      `json:"builtin_rules"`
	RuleFiles    int      `json:"rule_files"`
	RuleDirs     []string `json:"rule_dirs,omitempty"`
	// CompileError 非空表示规则加载失败（含文件与行号）。
	CompileError string `json:"compile_error,omitempty"`
	Message      string `json:"message,omitempty"`
	// Skipped 表示按 scan_yara=auto 主动跳过（未安装）。
	Skipped bool `json:"skipped,omitempty"`
}

var (
	builtinN int
)

// BuiltinYaraRuleCount 返回内置规则条数（按 "rule " 行统计）。
func BuiltinYaraRuleCount() int {
	countYaraRules()
	return builtinN
}

func countYaraRules() {
	re := regexp.MustCompile(`(?m)^\s*rule\s+\w+`)
	builtinN = len(re.FindAllIndex(builtinYaraRules, -1))
}

// builtinYaraFile 把内置规则落到 state 目录下的 yara/ 子目录，供 YARA 命令行加载。
// 每次调用都检查文件是否存在，不存在则重建——state 目录可能被清理，
// 一次性写入会导致文件缺失时 YARA 无法加载规则。
func builtinYaraFile(stateDir string) (string, error) {
	countYaraRules()
	dir := filepath.Join(stateDir, "yara")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	p := filepath.Join(dir, "secops-webshell.yar")
	if _, err := os.Stat(p); err != nil {
		if err := os.WriteFile(p, builtinYaraRules, 0o640); err != nil {
			return "", err
		}
	}
	return p, nil
}

// CollectYaraRuleFiles 汇总内置规则 + 自定义目录里的 *.yar/*.yara。
// 目录不存在不算错误（用户可能只是还没建），但会记在 warnings 里由界面提示。
func CollectYaraRuleFiles(stateDir string, dirs []string) (files []string, warnings []string) {
	p, err := builtinYaraFile(stateDir)
	if err != nil {
		warnings = append(warnings, "内置 webshell 规则写入失败: "+err.Error())
	} else {
		files = append(files, p)
	}
	for _, d := range dirs {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		entries, err := os.ReadDir(d)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("规则目录不可读 %s: %v", d, err))
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if ext != ".yar" && ext != ".yara" {
				continue
			}
			files = append(files, filepath.Join(d, e.Name()))
		}
	}
	return files, warnings
}

// DetectYara 探测本机 YARA 引擎。返回 nil 表示没有可用引擎（不是错误）。
func DetectYara(stateDir string, dirs []string) *YaraEngine {
	files, _ := CollectYaraRuleFiles(stateDir, dirs)
	var e *YaraEngine
	switch {
	case haveBin("yara"):
		e = &YaraEngine{Bin: "yara", Kind: "yara", RuleFiles: files}
	case haveBin("yr"):
		e = &YaraEngine{Bin: "yr", Kind: "yara-x", RuleFiles: files}
	default:
		return nil
	}
	if p, err := exec.LookPath(e.Bin); err == nil {
		e.Bin = p
	}
	e.Version = yaraVersion(e.Bin)
	return e
}

func haveBin(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func yaraVersion(bin string) string {
	out, err := exec.Command(bin, "--version").CombinedOutput()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(firstLine(string(out)))
}

// YaraStatusNow 现场探测 + 规则编译检查（不缓存，测试与 CLI 用）。
func YaraStatusNow(stateDir string, dirs []string) YaraStatus {
	st := YaraStatus{BuiltinRules: BuiltinYaraRuleCount(), RuleDirs: dirs}
	files, warns := CollectYaraRuleFiles(stateDir, dirs)
	st.RuleFiles = len(files)
	e := DetectYara(stateDir, dirs)
	if e == nil {
		st.Skipped = true
		st.Message = "未安装 yara / yara-x(yr)，已按 scan_yara=auto 跳过 webshell 规则扫描；" +
			"需要时安装 yara（apt install yara 或 dnf install yara）后重新扫描即可"
		return st
	}
	st.Available = true
	st.Kind, st.Bin, st.Version = e.Kind, e.Bin, e.Version
	if err := checkYaraRules(*e); err != nil {
		st.CompileError = err.Error()
		st.Message = "YARA 规则加载失败，本次扫描不会使用该引擎"
	} else {
		st.Message = fmt.Sprintf("可用：%s · %d 条内置 webshell 规则", e.Kind, st.BuiltinRules)
	}
	if len(warns) > 0 {
		st.Message += "；" + strings.Join(warns, "；")
	}
	return st
}

// yaraStatusCache 避免管理台每次轮询都跑一次规则编译。
var (
	yaraStatMu   sync.Mutex
	yaraStatAt   time.Time
	yaraStatKey  string
	yaraStatVal  YaraStatus
	yaraStatLife = 30 * time.Second
)

// YaraStatusCached 是给状态接口用的带缓存版本。
func YaraStatusCached(stateDir string, dirs []string) YaraStatus {
	key := stateDir + "\n" + strings.Join(dirs, "\n")
	yaraStatMu.Lock()
	defer yaraStatMu.Unlock()
	if yaraStatKey == key && time.Since(yaraStatAt) < yaraStatLife {
		return yaraStatVal
	}
	val := YaraStatusNow(stateDir, dirs)
	yaraStatKey, yaraStatAt, yaraStatVal = key, time.Now(), val
	return val
}

// InvalidateYaraStatusCache 在规则目录/引擎变化后清缓存（安装后立即刷新用）。
func InvalidateYaraStatusCache() {
	yaraStatMu.Lock()
	yaraStatKey, yaraStatAt = "", time.Time{}
	yaraStatMu.Unlock()
}

// checkYaraRules 用一次"扫描空目标"确认规则能编译。
//
// 经典 yara 的编译错误长这样：/path/r.yar(12): error: syntax error, unexpected ...
// 必须把文件和行号原样带出去，否则用户没法改自己的规则。
func checkYaraRules(e YaraEngine) error {
	if len(e.RuleFiles) == 0 {
		return fmt.Errorf("没有可加载的 YARA 规则文件")
	}
	empty, err := os.CreateTemp("", "secops-yara-empty-*")
	if err != nil {
		return err
	}
	empty.Close()
	defer os.Remove(empty.Name())

	var args []string
	if e.Kind == "yara-x" {
		args = append([]string{"check"}, e.RuleFiles...)
	} else {
		args = append([]string{"-w"}, e.RuleFiles...)
		args = append(args, empty.Name())
	}
	out, cmdErr := exec.Command(e.Bin, args...).CombinedOutput()
	text := string(out)
	if cmdErr == nil {
		return nil
	}
	if loc := compileErrorLine(text); loc != "" {
		return fmt.Errorf("YARA 规则编译失败：%s", loc)
	}
	return fmt.Errorf("YARA 引擎调用失败（%v）：%s", cmdErr, summarizeEngineOutput(text))
}

var reYaraCompileErr = regexp.MustCompile(`([^\s:]+\.ya?r)\((\d+)\):\s*(?:error|错误)[:：]?\s*(.+)`)

// compileErrorLine 从 yara 输出里提取"文件:行号: 原因"，取第一条。
func compileErrorLine(out string) string {
	if m := reYaraCompileErr.FindStringSubmatch(out); m != nil {
		return fmt.Sprintf("%s 第 %s 行：%s", m[1], m[2], strings.TrimSpace(m[3]))
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "error:") {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// ScanYara 扫描一批目标（文件或目录）。recursive 为真时目录会递归。
//
// 经典 yara 一次只接受一个目标，所以这里做"按目录归并"：同一目录下的多个文件
// 只起一次进程（递归扫目录），再把结果按文件集合过滤，避免增量扫描时成千上万次 fork。
func ScanYara(e YaraEngine, targets []string, recursive bool, maxMB int) ([]Hit, []string, error) {
	var hits []Hit
	var warns []string
	var errs []string
	var files []string
	var dirs []string
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		fi, err := os.Stat(t)
		if err != nil {
			warns = append(warns, fmt.Sprintf("%s: %v", t, err))
			continue
		}
		if fi.IsDir() {
			dirs = append(dirs, t)
		} else {
			files = append(files, t)
		}
	}
	for _, d := range dirs {
		h, w, e := runYara(e, d, true)
		hits = append(hits, h...)
		warns = append(warns, w...)
		if e != nil {
			errs = append(errs, e.Error())
		}
	}
	// 文件按目录分组；目录内文件数 >= 2 时递归扫目录再过滤。
	byDir := map[string][]string{}
	var order []string
	for _, f := range files {
		d := filepath.Dir(f)
		if _, ok := byDir[d]; !ok {
			order = append(order, d)
		}
		byDir[d] = append(byDir[d], f)
	}
	for _, d := range order {
		list := byDir[d]
		if len(list) == 1 {
			h, w, e := runYara(e, list[0], false)
			hits = append(hits, h...)
			warns = append(warns, w...)
			if e != nil {
				errs = append(errs, e.Error())
			}
			continue
		}
		h, w, e := runYara(e, d, true)
		warns = append(warns, w...)
		if e != nil {
			errs = append(errs, e.Error())
		}
		hits = append(hits, filterYaraHits(h, list)...)
	}
	if len(errs) > 0 {
		return hits, warns, fmt.Errorf("%s", strings.Join(dedupeMessages(errs), "; "))
	}
	return hits, warns, nil
}

func filterYaraHits(hits []Hit, files []string) []Hit {
	want := make(map[string]bool, len(files))
	for _, f := range files {
		want[filepath.Clean(f)] = true
	}
	var out []Hit
	for _, h := range hits {
		if want[filepath.Clean(h.Path)] {
			out = append(out, h)
		}
	}
	return out
}

// runYara 跑一次 yara，返回命中、告警与失败原因。
func runYara(e YaraEngine, target string, recursive bool) ([]Hit, []string, error) {
	args := []string{"-w"}
	if recursive {
		args = append(args, "-r")
	}
	if e.Kind == "yara-x" {
		args = append([]string{"scan"}, args...)
	}
	args = append(args, e.RuleFiles...)
	args = append(args, target)

	out, err := exec.Command(e.Bin, args...).CombinedOutput()
	text := string(out)
	hits := parseYaraHits(text)
	var warns []string
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "error scanning") || strings.Contains(line, "warning:") {
			if len(warns) < maxWalkWarnings {
				warns = append(warns, strings.TrimSpace(line))
			}
		}
	}
	if err != nil {
		if loc := compileErrorLine(text); loc != "" {
			return hits, warns, fmt.Errorf("YARA 规则编译失败：%s", loc)
		}
		return hits, warns, fmt.Errorf("YARA 扫描失败（%v）：%s", err, summarizeEngineOutput(text))
	}
	return hits, warns, nil
}

// parseYaraHits 解析 yara 的输出行："规则名 文件路径"（命名空间前缀保留在签名里）。
func parseYaraHits(out string) []Hit {
	var hits []Hit
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		t := strings.TrimSpace(line)
		if t == "" || strings.Contains(t, ": error") || strings.Contains(t, "warning:") {
			continue
		}
		i := strings.IndexAny(t, " \t")
		if i <= 0 {
			continue
		}
		sig := t[:i]
		path := strings.TrimSpace(t[i:])
		if path == "" || !strings.HasPrefix(path, "/") {
			continue
		}
		hits = append(hits, Hit{Path: path, Signature: sig, Engine: "yara", Raw: t})
	}
	return hits
}

// FormatYaraVersion 只在状态页用，避免空版本显示成"()"。
func FormatYaraVersion(kind, version string) string {
	if version == "" {
		return kind
	}
	return kind + " " + version
}

// ResolveYara 按 scan_yara 配置决定本次扫描用不用 YARA。
//
// 返回的 note 会写进 ScanReport.EngineNote，说明"为什么没用/用了哪种"。
func ResolveYara(mode string, stateDir string, dirs []string) (*YaraEngine, string) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "off":
		return nil, "已按 av.scan_yara=off 关闭 YARA 引擎"
	}
	e := DetectYara(stateDir, dirs)
	if e == nil {
		if strings.EqualFold(strings.TrimSpace(mode), "on") {
			return nil, "av.scan_yara=on 但本机没有 yara / yara-x(yr)，本次只有 ClamAV 结果；装好 yara 后重新扫描"
		}
		return nil, "YARA 未安装（scan_yara=auto），本次只有 ClamAV 结果"
	}
	if err := checkYaraRules(*e); err != nil {
		return nil, err.Error() + "；本次只有 ClamAV 结果"
	}
	return e, fmt.Sprintf("已启用 YARA（%s %s，%d 个规则文件）", e.Kind, e.Version, len(e.RuleFiles))
}
