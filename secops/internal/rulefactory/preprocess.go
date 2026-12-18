package rulefactory

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// httpStatusRe 从日志行中提取 HTTP 状态码：匹配双引号请求后跟三位状态码。
var httpStatusRe = regexp.MustCompile(`"[^"]*"\s+(\d{3})`)

// ExtractHTTP200 从日志行中筛选状态码为 200 的行。
func ExtractHTTP200(lines []string) []string {
	out := make([]string, 0)
	for _, ln := range lines {
		m := httpStatusRe.FindStringSubmatch(ln)
		if len(m) >= 2 && m[1] == "200" {
			out = append(out, ln)
		}
	}
	return out
}

// ExistingFilter 是一条已安装的 fail2ban filter 的去重依据。
type ExistingFilter struct {
	Name        string
	FailRegex   string
	IgnoreRegex string
	FilterFile  string
	compiled    *regexp.Regexp
	ignore      *regexp.Regexp
}

var (
	failRegexLineRe   = regexp.MustCompile(`(?m)^\s*failregex\s*=\s*(.*)$`)
	ignoreRegexLineRe = regexp.MustCompile(`(?m)^\s*ignoreregex\s*=\s*(.*)$`)
	namedGroupRe      = regexp.MustCompile(`\(\?P<[^>]+>`)
)

// compileFailRegex 把 fail2ban 的 Python 风格正则翻译成 Go 正则并编译。
//
// 步骤：<HOST> 替换为 IP/地址字符集 → 直接编译 → 失败则把 Python 命名组
// (?P<name>) 替换为普通捕获组 ( 后再编译 → 仍失败返回 nil（表示该 filter 跳过）。
// 空串直接返回 nil：空正则会匹配任意行，若误当作过滤器会把全部行判为已覆盖。
func compileFailRegex(failRegex string) *regexp.Regexp {
	if strings.TrimSpace(failRegex) == "" {
		return nil
	}
	s := strings.ReplaceAll(failRegex, "<HOST>", "[0-9a-fA-F:.]+")
	re, err := regexp.Compile(s)
	if err == nil {
		return re
	}
	// 降级：去掉 Python 命名组语法，保留捕获语义。
	s2 := namedGroupRe.ReplaceAllString(s, "(")
	re2, err2 := regexp.Compile(s2)
	if err2 == nil {
		return re2
	}
	return nil
}

// LoadExistingFilters 遍历 filterDir 下的 *.conf 文件，解析 failregex / ignoreregex。
// filterDir 不存在时返回空切片不报错。编译失败的 filter 仍返回（compiled=nil，由调用方跳过）。
func LoadExistingFilters(filterDir string) ([]ExistingFilter, error) {
	ents, err := os.ReadDir(filterDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []ExistingFilter
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".conf")
		path := filepath.Join(filterDir, e.Name())
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		content := string(b)
		failRegex, ignoreRegex := parseFilterRegexes(content)
		// 跳过没有 failregex 的 .conf：它们是 fail2ban 的公共包含/配置文件
		// （如 apache-common.conf、common.conf），不是可匹配的过滤器；
		// 空 failregex 会匹配任意行，会把全部日志误判为已覆盖。
		if strings.TrimSpace(failRegex) == "" {
			continue
		}
		f := ExistingFilter{
			Name:        name,
			FailRegex:   failRegex,
			IgnoreRegex: ignoreRegex,
			FilterFile:  path,
		}
		f.compiled = compileFailRegex(failRegex)
		if ignoreRegex != "" {
			f.ignore = compileFailRegex(ignoreRegex)
		}
		out = append(out, f)
	}
	return out, nil
}

// parseFilterRegexes 从 filter 文件内容中提取 failregex 和 ignoreregex（多行用 \n 连接）。
func parseFilterRegexes(content string) (failRegex, ignoreRegex string) {
	frMatches := failRegexLineRe.FindAllStringSubmatch(content, -1)
	if len(frMatches) > 0 {
		parts := make([]string, 0, len(frMatches))
		for _, m := range frMatches {
			parts = append(parts, m[1])
		}
		failRegex = strings.Join(parts, "\n")
	}
	igMatches := ignoreRegexLineRe.FindAllStringSubmatch(content, -1)
	if len(igMatches) > 0 {
		parts := make([]string, 0, len(igMatches))
		for _, m := range igMatches {
			parts = append(parts, m[1])
		}
		ignoreRegex = strings.Join(parts, "\n")
	}
	return
}

// FilterUnmatched 剔除能被现有 filter 匹配的行。
//
// 返回 unmatched（保留为候选）、matched（被现有规则剔除）、skippedFilters（编译失败被跳过的 filter 名）。
// 规则：一行被某 filter 的 failregex 命中且不被其 ignoreregex 命中即归 matched；
// 未被任何 filter 匹配、且不被任何 filter 的 ignoreregex 排除的行归 unmatched；
// compiled 为 nil 的 filter 记入 skippedFilters，其对应行保留为候选。
func FilterUnmatched(lines []string, filters []ExistingFilter) (unmatched, matched []string, skippedFilters []string) {
	for _, f := range filters {
		if f.compiled == nil {
			skippedFilters = append(skippedFilters, f.Name)
		}
	}
	for _, ln := range lines {
		matchedLine := false
		for _, f := range filters {
			if f.compiled == nil {
				continue
			}
			if f.ignore != nil && f.ignore.MatchString(ln) {
				continue
			}
			if f.compiled.MatchString(ln) {
				matchedLine = true
				break
			}
		}
		if matchedLine {
			matched = append(matched, ln)
			continue
		}
		// 未被匹配，检查是否被任一 ignoreregex 排除。
		ignored := false
		for _, f := range filters {
			if f.ignore != nil && f.ignore.MatchString(ln) {
				ignored = true
				break
			}
		}
		if !ignored {
			unmatched = append(unmatched, ln)
		}
	}
	return
}

// matchFilterLine 检查一行是否被某条现有 filter 的 failregex 命中（忽略 ignoreregex）。
// 返回首个匹配的 filter 名；无匹配返回空字符串。
func matchFilterLine(line string, filters []ExistingFilter) string {
	for _, f := range filters {
		if f.compiled == nil {
			continue
		}
		if f.ignore != nil && f.ignore.MatchString(line) {
			continue
		}
		if f.compiled.MatchString(line) {
			return f.Name
		}
	}
	return ""
}

// PreprocessResult 是一次预处理的统计与产物。
type PreprocessResult struct {
	TotalLines     int       `json:"total_lines"`
	HTTP200Lines   int       `json:"http200_lines"`
	RemovedByDedup int       `json:"removed_by_dedup"`
	Remaining      []string  `json:"remaining"`
	SkippedFilters []string  `json:"skipped_filters,omitempty"`
	Sources        []string  `json:"sources"`
	RunAt          time.Time `json:"run_at"`
	// Clusters 是剩余行聚类后的簇列表（含代表行），供前端展示与选择。
	Clusters     []Cluster `json:"clusters,omitempty"`
	ClusterTotal int       `json:"cluster_total,omitempty"`
}

// RunPreprocess 对给定日志文件执行每日预处理：读取全部日志行（不限状态码），
// 对全部行做聚类采样返回簇列表。逐簇用代表行检查是否被现有 fail2ban 规则覆盖，
// 已覆盖的簇标注 MatchedFilter，供前端标识并不可选。
func RunPreprocess(logPaths []string, filterDir string) (PreprocessResult, error) {
	res := PreprocessResult{
		Remaining: []string{},
		Sources:   logPaths,
		RunAt:     time.Now().UTC(),
	}

	// 加载现有 filter（只需加载一次，多文件共用）。
	filters, err := LoadExistingFilters(filterDir)
	if err != nil {
		return res, err
	}

	// 逐文件读取 → 统计被现有规则覆盖的行数，并对全部日志行（不限状态码）
	// 做聚类（含已覆盖行），以便前端标识哪些簇已被覆盖。
	var allRemaining []string
	sources := make([]Source, 0, len(logPaths))
	for _, p := range logPaths {
		lines, err := readLogLines(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return res, err
		}
		res.TotalLines += len(lines)
		res.HTTP200Lines += len(ExtractHTTP200(lines))

		// 统计被现有规则覆盖的行数（基于全部原始行匹配）。
		for _, ln := range lines {
			if matchFilterLine(ln, filters) != "" {
				res.RemovedByDedup++
			}
		}

		if len(lines) == 0 {
			continue
		}
		name := filepath.Base(p)
		if name == "" || name == "." {
			name = filepath.Base(p)
		}
		var b strings.Builder
		for _, ln := range lines {
			b.WriteString(ln)
			b.WriteString("\n")
		}
		sources = append(sources, Source{Name: name, Path: p, Log: []byte(b.String())})
		allRemaining = append(allRemaining, lines...)
	}
	res.Remaining = allRemaining

	// 对全部日志行做聚类采样，返回簇列表（含代表行）供前端展示与选择。
	if len(sources) > 0 {
		sample := BuildSample(sources, SampleOptions{
			MaxLines:          DefaultSampleLines,
			TopClusters:       DefaultTopClusters,
			SamplesPerCluster: DefaultSamplesPerClust,
		})
		// 逐簇用代表行检查是否被现有 fail2ban 规则覆盖，标注 MatchedFilter。
		for i := range sample.Clusters {
			for _, s := range sample.Clusters[i].Samples {
				if name := matchFilterLine(s, filters); name != "" {
					sample.Clusters[i].MatchedFilter = name
					break
				}
			}
		}
		res.Clusters = sample.Clusters
		res.ClusterTotal = sample.ClusterTotal
	}
	return res, nil
}

// readLogLines 逐行读取日志文件，单行上限 1MB 防止异常行撑爆内存。
func readLogLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return out, err
	}
	return out, nil
}
