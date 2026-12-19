// scan.go 把"扫描 → 处置 → 记录/告警"做成可复用的一步，供 CLI 与 daemon 调度共用。
//
// 与 av.go 的分工：
//   - av.go     单路径扫描、命中判定、隔离区；
//   - scan.go   批量扫描（全盘递归 / 增量文件列表）、处置、审计与报告结构。
package av

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"secops/internal/audit"
)

// maxIncrementalFiles 限制一次增量扫描的候选文件数，防止异常目录把内存打满。
const maxIncrementalFiles = 200000

// maxFileListFiles 限制全盘扫描写入 clamdscan --file-list 的文件数（流式写，内存恒定）。
const maxFileListFiles = 2000000

// errWalkLimit 是遍历达到上限时的哨兵错误。
var errWalkLimit = fmt.Errorf("candidate limit reached")

// maxWalkWarnings 限制遍历告警条数：权限不足的目录可能成百上千，报告里只留前 100 条。
const maxWalkWarnings = 100

// ScanRequest 描述一次扫描。
type ScanRequest struct {
	// Mode 只用于报告：full|incremental|path
	Mode string
	// Roots 扫描根目录（full/path 传目录，incremental 传目录用于遍历）
	Roots []string
	// Since 仅 incremental 使用：只扫 mtime >= Since 的文件
	Since time.Time
	// ExcludeDirs 跳过的目录（绝对路径）
	ExcludeDirs []string
	// MaxFileSizeMB 0 表示不限
	MaxFileSizeMB int
	// Action 处置动作 quarantine|delete|alert
	Action string
	// DryRun 只给出"会怎么做"，不搬文件、不删文件、不写审计
	DryRun bool
	// Yara 非空时，ClamAV 之后再用 YARA 规则扫一遍，命中合并进同一份报告。
	// 置空（未安装/关闭）时行为与之前完全一致。
	Yara *YaraEngine
}

// Handled 是一条命中的处置结果。
type Handled struct {
	Path      string `json:"path"`
	Signature string `json:"signature"`
	Action    string `json:"action"`
	ID        string `json:"id,omitempty"`
	Note      string `json:"note,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Disposition 是本次扫描所有命中的处置汇总。
type Disposition struct {
	Handled  []Handled `json:"handled,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
	Deleted  []string  `json:"deleted,omitempty"`
	Errors   []string  `json:"errors,omitempty"`
}

// ScanReport 是一次扫描的完整结果。
type ScanReport struct {
	Mode           string     `json:"mode"`
	Roots          []string   `json:"roots"`
	Since          *time.Time `json:"since,omitempty"`
	CandidateFiles int        `json:"candidate_files,omitempty"`
	Truncated      bool       `json:"truncated,omitempty"`
	Engine         string     `json:"engine,omitempty"`
	// EngineNote 说明本次为什么用这个引擎（自动启动 clamd、降级 clamscan 的原因）。
	// 只在非默认路径时出现，界面据此解释"为什么这次很慢"。
	EngineNote  string      `json:"engine_note,omitempty"`
	Hits        []Hit       `json:"hits"`
	Disposition Disposition `json:"disposition"`
	ScanError   string      `json:"scan_error,omitempty"`
	Errors      []string    `json:"errors,omitempty"`
	StartedAt   time.Time   `json:"started_at"`
	FinishedAt  time.Time   `json:"finished_at"`
	DurationMS  int64       `json:"duration_ms"`
}

// scanArgs 构造 clamscan 的参数。
//
// clamdscan 不支持 --recursive/--exclude-dir/--max-filesize（这些由 clamd.conf 控制），
// 因此 clamdscan 路径统一用"遍历出文件清单 → --file-list"来应用排除规则与大小上限。
func scanArgs(e Engine, recursive bool, excludes []string, maxMB int) []string {
	if e.Kind == "clamdscan" {
		return []string{"--fdpass", "--multiscan", "--no-summary"}
	}
	args := []string{"--no-summary"}
	if recursive {
		args = append(args, "--recursive")
	}
	if maxMB > 0 {
		args = append(args, fmt.Sprintf("--max-filesize=%dM", maxMB))
	}
	for _, dir := range excludes {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		// ClamAV 的 --exclude-dir 接受正则；锚定到目录边界，避免 /proc 误伤 /foo/proc。
		re := "^" + regexp.QuoteMeta(filepath.Clean(dir)) + `(/|$)`
		args = append(args, "--exclude-dir="+re)
	}
	return args
}

func runEngine(e Engine, args []string) ([]Hit, error) {
	if e.Kind == "clamdscan" && e.Conf != "" {
		args = append([]string{"--config-file=" + e.Conf}, args...)
	}
	hits, err, text := runEngineOnce(e, args)
	if err != nil && needsStreamFallback(args, text) {
		// --fdpass 在 secopsd 的 ProtectSystem=strict 沙箱里会被 clamd 判成
		// "Not a regular file"（fd 跨 mount namespace 的已知现象）；改用 --stream
		// 让客户端把内容流给 clamd，功能不受影响，只是多一次 IPC 拷贝。
		h2, err2, _ := runEngineOnce(e, withStream(args))
		if err2 == nil {
			return h2, nil
		}
		hits = append(hits, h2...)
	}
	return hits, err
}

// runEngineOnce 跑一次扫描器，返回命中、错误与原始输出（供降级判断）。
func runEngineOnce(e Engine, args []string) ([]Hit, error, string) {
	cmd := exec.Command(e.Bin, args...)
	out, err := cmd.CombinedOutput()
	text := string(out)
	hits := parseHits(text, e.Kind)
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			if code := ee.ExitCode(); code == 0 || code == 1 {
				return hits, nil, text
			}
		}
		return hits, fmt.Errorf("扫描执行失败: %v: %s", err, summarizeEngineOutput(text)), text
	}
	return hits, nil, text
}

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

// needsStreamFallback 判断是否需要把 --fdpass 换成 --stream 重试。
func needsStreamFallback(args []string, out string) bool {
	if !hasArg(args, "--fdpass") {
		return false
	}
	return strings.Contains(out, "Not a regular file") || strings.Contains(out, "Permission denied")
}

// isNoiseScanErr 判断扫描器错误是否仅为非致命噪声（如 "Not a regular file"、
// "Permission denied"）。这类错误是扫描器对特殊文件的逐文件提示，常规文件
// 扫描仍成功，不应把整轮扫描标记为失败。包含致命关键词时不归为噪声。
func isNoiseScanErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	// 致命关键词：出现即视为致命错误，不归为噪声
	for _, p := range []string{
		"Could not connect to clamd",
		"cannot open",
		"command not found",
		"No such file or directory",
	} {
		if strings.Contains(msg, p) {
			return false
		}
	}
	// 必须包含至少一个噪声关键词才算噪声
	return strings.Contains(msg, "Not a regular file") || strings.Contains(msg, "Permission denied")
}

func withStream(args []string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--fdpass" {
			a = "--stream"
		}
		out = append(out, a)
	}
	return out
}

// maxEngineOutput 限制写进错误文本/审计的扫描器输出。
//
// clamscan 对特殊文件（如 /boot/System.map-*）会输出海量 stderr；整段塞进
// error 会让 av.scan 的一条审计记录达到 20+ MB，超过审计尾部读取窗口，
// 重启时守护进程无法恢复 seq/lastHash，进而无法执行 Boot 自愈。
const maxEngineOutput = 4096

func boundedEngineOutput(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxEngineOutput {
		return s
	}
	cut := maxEngineOutput
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("\n...(扫描器输出共 %d 字节，已截断)", len(s))
}

// reClamdSocket 匹配 clamdscan 连不上 clamd 的那句固定报错。
var reClamdSocket = regexp.MustCompile(`Could not connect to clamd on (?:LocalSocket|TCPAddr)\s+([^\s:]+)`)

// summarizeEngineOutput 把扫描器 stderr 压成"一条原因"。
// 典型场景：clamdscan 对每个文件都打一遍 "Could not connect to clamd on LocalSocket ..."，
// 原样返回就是十几屏重复，用户只想知道"clamd 没跑"。
func summarizeEngineOutput(s string) string {
	if m := reClamdSocket.FindStringSubmatch(s); m != nil {
		return "clamd 未运行或 socket 不可用（" + m[1] + "）：请启动 clamav-daemon；本机有 clamscan 时 secops 会自动降级扫描"
	}
	seen := map[string]bool{}
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		lines = append(lines, line)
		if len(lines) >= 6 {
			break
		}
	}
	return boundedEngineOutput(strings.Join(lines, "\n"))
}

// dedupeMessages 去掉重复/空错误，并限制条数：界面只展示一条主因 + 可展开细节。
func dedupeMessages(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range in {
		m = strings.TrimSpace(m)
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
		if len(out) >= 6 {
			break
		}
	}
	return out
}

// scanWithList 把文件清单写到临时文件，交给 clamdscan --file-list。
func scanWithList(e Engine, files []string) ([]Hit, error) {
	if len(files) == 0 {
		return nil, nil
	}
	tmp, err := os.CreateTemp("", "secops-av-list-*.txt")
	if err != nil {
		return nil, err
	}
	name := tmp.Name()
	defer os.Remove(name)
	for _, f := range files {
		if _, err := fmt.Fprintln(tmp, f); err != nil {
			tmp.Close()
			return nil, err
		}
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	return runEngine(e, []string{"--fdpass", "--multiscan", "--no-summary", "--file-list=" + name})
}

// ScanRoots 对每个根目录递归扫描；单个根失败不影响其它根。
// warnings 是可跳过的遍历/截断提示，error 才是扫描器调用失败。
func ScanRoots(e Engine, roots, excludes []string, maxMB int) ([]Hit, []string, error) {
	if e.Kind == "clamdscan" {
		hits, warns, err := scanRootsViaList(e, roots, excludes, maxMB)
		if err != nil && isNoiseScanErr(err) {
			warns = append(warns, err.Error())
			err = nil
		}
		return hits, warns, err
	}
	var hits []Hit
	var warns []string
	var scanErrs []string
	args := scanArgs(e, true, excludes, maxMB)
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		h, err := runEngine(e, append(append([]string{}, args...), root))
		hits = append(hits, h...)
		if err != nil {
			if isNoiseScanErr(err) {
				warns = append(warns, err.Error())
			} else {
				scanErrs = append(scanErrs, err.Error())
			}
		}
	}
	if len(scanErrs) > 0 {
		return hits, warns, fmt.Errorf("%s", strings.Join(dedupeMessages(scanErrs), "; "))
	}
	return hits, warns, nil
}

// scanRootsViaList 为 clamdscan 走"流式文件清单"，确保 exclude_dirs / max_file_size 生效。
func scanRootsViaList(e Engine, roots, excludes []string, maxMB int) ([]Hit, []string, error) {
	tmp, err := os.CreateTemp("", "secops-av-roots-*.txt")
	if err != nil {
		return nil, nil, err
	}
	name := tmp.Name()
	defer os.Remove(name)
	count, truncated, warns := writeFileList(roots, excludes, time.Time{}, maxMB, tmp)
	if err := tmp.Close(); err != nil {
		warns = append(warns, err.Error())
	}
	if truncated {
		warns = append(warns, "候选文件超过上限（200 万），清单已截断")
	}
	if count == 0 {
		return nil, warns, nil
	}
	hits, rerr := runEngine(e, []string{"--fdpass", "--multiscan", "--no-summary", "--file-list=" + name})
	return hits, warns, rerr
}

// ScanFiles 扫描显式文件列表（增量扫描用）。
func ScanFiles(e Engine, files []string, maxMB int) ([]Hit, []string, error) {
	if e.Kind == "clamdscan" {
		h, err := scanWithList(e, files)
		if err != nil && isNoiseScanErr(err) {
			return h, []string{err.Error()}, nil
		}
		return h, nil, err
	}
	var hits []Hit
	var warns []string
	var scanErrs []string
	const batch = 200
	args := scanArgs(e, false, nil, maxMB)
	for i := 0; i < len(files); i += batch {
		end := i + batch
		if end > len(files) {
			end = len(files)
		}
		h, err := runEngine(e, append(append([]string{}, args...), files[i:end]...))
		hits = append(hits, h...)
		if err != nil {
			if isNoiseScanErr(err) {
				warns = append(warns, err.Error())
			} else {
				scanErrs = append(scanErrs, err.Error())
			}
		}
	}
	if len(scanErrs) > 0 {
		return hits, warns, fmt.Errorf("%s", strings.Join(dedupeMessages(scanErrs), "; "))
	}
	return hits, warns, nil
}

// CollectFiles 遍历目录，收集 mtime >= since 且不超过大小上限的普通文件。
//
// 只读遍历，不跟随符号链接；权限不足的目录跳过并记录，不中断整轮扫描。
func CollectFiles(roots, excludeDirs []string, since time.Time, maxSizeMB int) (files []string, truncated bool, errs []string) {
	truncated, errs = walkFiles(roots, excludeDirs, since, int64(maxSizeMB)*1024*1024, func(p string) error {
		files = append(files, p)
		if len(files) >= maxIncrementalFiles {
			return errWalkLimit
		}
		return nil
	})
	return files, truncated, errs
}

// writeFileList 把候选文件逐行写入 w（全盘扫描给 clamdscan --file-list 用）。
func writeFileList(roots, excludeDirs []string, since time.Time, maxSizeMB int, w io.Writer) (count int, truncated bool, errs []string) {
	truncated, errs = walkFiles(roots, excludeDirs, since, int64(maxSizeMB)*1024*1024, func(p string) error {
		if _, err := fmt.Fprintln(w, p); err != nil {
			return err
		}
		count++
		if count >= maxFileListFiles {
			return errWalkLimit
		}
		return nil
	})
	return count, truncated, errs
}

// walkFiles 是 CollectFiles / writeFileList 共用的遍历器。
func walkFiles(roots, excludeDirs []string, since time.Time, maxBytes int64, emit func(string) error) (truncated bool, errs []string) {
	var excludes []string
	for _, d := range excludeDirs {
		if d = strings.TrimSpace(d); d != "" {
			excludes = append(excludes, filepath.Clean(d))
		}
	}
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				if len(errs) < maxWalkWarnings {
					errs = append(errs, fmt.Sprintf("%s: %v", path, err))
				}
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if isExcludedDir(path, excludes) {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			info, ierr := d.Info()
			if ierr != nil || !info.Mode().IsRegular() {
				return nil
			}
			if !since.IsZero() && info.ModTime().Before(since) {
				return nil
			}
			if maxBytes > 0 && info.Size() > maxBytes {
				return nil
			}
			return emit(path)
		})
		if err == errWalkLimit {
			truncated = true
			break
		}
		if err != nil {
			if len(errs) < maxWalkWarnings {
				errs = append(errs, fmt.Sprintf("%s: %v", root, err))
			}
		}
	}
	return truncated, errs
}

func isExcludedDir(path string, excludes []string) bool {
	p := filepath.Clean(path)
	for _, ex := range excludes {
		if p == ex || strings.HasPrefix(p, ex+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// HandleHits 执行处置并写审计。DryRun 时只计算动作，不产生副作用。
func HandleHits(hits []Hit, action string, dry bool, q Quarantine, lg *audit.Log, actor string) Disposition {
	var disp Disposition
	// 同一文件可能同时被 ClamAV 签名和 YARA 规则命中：只处置一次，
	// 否则第二条会因为"文件已被搬走"报一条假错误，把报告刷成失败。
	done := map[string]bool{}
	for _, h := range hits {
		act, note := Decide(action, h.Path)
		if done[h.Path] {
			disp.Handled = append(disp.Handled, Handled{
				Path: h.Path, Signature: h.Signature, Action: act,
				Note: "同一文件已被前一条命中处置（" + h.Engine + "）",
			})
			continue
		}
		rec := Handled{Path: h.Path, Signature: h.Signature, Action: act, Note: note}
		if dry {
			disp.Handled = append(disp.Handled, rec)
			continue
		}
		auditResult := "ok"
		var auditErr string
		switch act {
		case "alert":
			// 只记录，不处置
		case "quarantine":
			f, err := q.Add(h, "quarantine", note)
			if err != nil {
				rec.Error = err.Error()
				auditResult, auditErr = "error", err.Error()
				disp.Errors = append(disp.Errors, fmt.Sprintf("隔离失败 %s: %v", h.Path, err))
			} else {
				rec.ID = f.ID
				disp.Findings = append(disp.Findings, f)
				done[h.Path] = true
			}
		case "delete":
			if err := os.Remove(h.Path); err != nil {
				rec.Error = err.Error()
				auditResult, auditErr = "error", err.Error()
				disp.Errors = append(disp.Errors, fmt.Sprintf("删除失败 %s: %v", h.Path, err))
			} else {
				disp.Deleted = append(disp.Deleted, h.Path)
				done[h.Path] = true
			}
		}
		disp.Handled = append(disp.Handled, rec)
		if lg != nil {
			detail := map[string]any{"signature": h.Signature, "action": act, "engine": h.Engine}
			if rec.ID != "" {
				detail["id"] = rec.ID
			}
			if auditErr != "" {
				detail["error"] = auditErr
			}
			lg.Append(audit.Entry{Actor: actor, Action: "av.detect", Target: h.Path,
				Result: auditResult, Detail: detail})
		}
	}
	return disp
}

// mergeHits 合并两个引擎的命中，按 引擎+路径+签名 去重（同一文件被两条规则命中要都保留）。
func mergeHits(a, b []Hit) []Hit {
	out := make([]Hit, 0, len(a)+len(b))
	seen := map[string]bool{}
	for _, h := range append(append([]Hit{}, a...), b...) {
		key := h.Engine + "\x00" + h.Path + "\x00" + h.Signature
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, h)
	}
	return out
}

// Execute 执行一次扫描并处置。即使部分根失败，已命中的文件也照常处置。
func Execute(eng Engine, req ScanRequest, q Quarantine, lg *audit.Log, actor string) (ScanReport, error) {
	rep := ScanReport{Mode: req.Mode, Roots: req.Roots, Engine: eng.Kind, StartedAt: time.Now()}
	if !req.Since.IsZero() {
		s := req.Since
		rep.Since = &s
	}

	var hits []Hit
	var warns []string
	var scanErr error
	var files []string
	if req.Mode == "incremental" {
		var truncated bool
		var cerrs []string
		files, truncated, cerrs = CollectFiles(req.Roots, req.ExcludeDirs, req.Since, req.MaxFileSizeMB)
		rep.CandidateFiles = len(files)
		rep.Truncated = truncated
		warns = append(warns, cerrs...)
		if len(files) > 0 {
			h, swarns, serr := ScanFiles(eng, files, req.MaxFileSizeMB)
			hits = h
			warns = append(warns, swarns...)
			scanErr = serr
		}
	} else {
		h, swarns, serr := ScanRoots(eng, req.Roots, req.ExcludeDirs, req.MaxFileSizeMB)
		hits = h
		warns = swarns
		scanErr = serr
	}

	// 第二个引擎：YARA webshell 规则。跑在 ClamAV 之后，命中合并进同一份报告，
	// 处置/告警/审计仍走下面同一套 HandleHits，不另建链路。
	if req.Yara != nil {
		targets := req.Roots
		if len(files) > 0 {
			targets = files
		}
		yhits, ywarns, yerr := ScanYara(*req.Yara, targets, req.Mode != "realtime", req.MaxFileSizeMB)
		warns = append(warns, ywarns...)
		if len(yhits) > 0 {
			hits = mergeHits(hits, yhits)
		}
		if yerr != nil {
			// YARA 失败不影响 ClamAV 结论：记进 Errors，扫描整体仍算成功。
			warns = append(warns, "YARA: "+yerr.Error())
		}
	}

	rep.Hits = hits
	rep.Disposition = HandleHits(hits, req.Action, req.DryRun, q, lg, actor)
	rep.Errors = dedupeMessages(warns)
	if scanErr != nil {
		rep.ScanError = scanErr.Error()
		rep.Errors = dedupeMessages(append(rep.Errors, scanErr.Error()))
	}
	rep.FinishedAt = time.Now()
	rep.DurationMS = rep.FinishedAt.Sub(rep.StartedAt).Milliseconds()
	return rep, scanErr
}

// LogScan 写一条扫描汇总审计（单条命中另由 HandleHits 写 av.detect）。
func LogScan(lg *audit.Log, actor string, rep ScanReport) {
	if lg == nil {
		return
	}
	result := "ok"
	if rep.ScanError != "" {
		result = "error"
	}
	detail := map[string]any{
		"mode":        rep.Mode,
		"roots":       rep.Roots,
		"hits":        len(rep.Hits),
		"quarantined": len(rep.Disposition.Findings),
		"deleted":     len(rep.Disposition.Deleted),
		"duration_ms": rep.DurationMS,
		"engine":      rep.Engine,
	}
	if rep.EngineNote != "" {
		detail["engine_note"] = rep.EngineNote
	}
	if rep.CandidateFiles > 0 {
		detail["candidate_files"] = rep.CandidateFiles
	}
	if rep.Truncated {
		detail["truncated"] = true
	}
	if rep.Since != nil {
		detail["since"] = rep.Since.Format(time.RFC3339)
	}
	if len(rep.Errors) > 0 {
		shown := rep.Errors
		if len(shown) > 5 {
			shown = shown[:5]
		}
		detail["errors"] = shown
	}
	lg.Append(audit.Entry{Actor: actor, Action: "av.scan", Target: rep.Mode, Result: result, Detail: detail})
}
