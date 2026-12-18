package rulefactory

// cluster.go：日志聚类采样。
//
// 旧做法是"取前 N 行裸样本"，日志里大量重复的扫描行会把预算吃光，
// 模型看不到低频但关键的形态。这里改成：
//
//	脱敏 → 模板化（数字/十六进制/UUID/时间戳/URL/文件路径/长 token → 占位符）
//	→ 同模板归并成簇 → 按频次降序取 top N 簇 → 每簇挑 1..3 条"字段最完整"代表行
//
// 约束（与方案 §5.3.3 一致）：
//   - 先脱敏再聚类：进入模板与代表行的内容已经不含真实 IP/邮箱/令牌；
//   - 预算：代表行总数 ≤300 行（默认 200），每行 ≤500 字节；
//   - 簇统计只落模板与计数，不落原始行；IP 只记"不同来源数 + 最高频占比"，
//     不记任何地址（脱敏后仍能看出"单 IP 刷 vs 多 IP 分散"的形态）；
//   - 多日志源合并聚类，每簇标注来源与出现次数。

import (
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 聚类采样默认值。
const (
	DefaultTopClusters     = 40
	MaxTopClusters         = 100
	MaxSamplesPerCluster   = 3
	DefaultSamplesPerClust = 3
)

// Source 是一份待聚类的日志内容。
type Source struct {
	Name string
	Path string
	Log  []byte
}

// ClusterSummary 是可落盘/可审计的簇统计：只有脱敏模板与计数，没有原始行。
// MatchedFilter 记录覆盖该簇的现有 fail2ban 规则名；空字符串表示未被覆盖。
type ClusterSummary struct {
	Template      string         `json:"template"`
	Count         int            `json:"count"`
	Sources       map[string]int `json:"sources,omitempty"`
	DistinctIPs   int            `json:"distinct_ips"`
	TopIPShare    int            `json:"top_ip_share"`
	FirstSeen     string         `json:"first_seen,omitempty"`
	LastSeen      string         `json:"last_seen,omitempty"`
	MatchedFilter string         `json:"matched_filter,omitempty"`
}

// Cluster 在统计之外还带代表行（仅用于拼 prompt，可落盘但已脱敏）。
// Index 是簇在原始列表中的序号（从 1 起），用于选中簇后保持原始编号。
type Cluster struct {
	ClusterSummary
	Index   int      `json:"index,omitempty"`
	Samples []string `json:"samples,omitempty"`
}

// SampleOptions 控制聚类采样预算。
type SampleOptions struct {
	// MaxLines 是代表行总预算，0 = 200，上限 300。
	MaxLines int
	// TopClusters 是取频次最高的前 N 簇，0 = 40，上限 100。
	TopClusters int
	// SamplesPerCluster 是每簇代表行数，0 = 3，范围 1..3。
	SamplesPerCluster int
}

// SampleResult 是聚类后的采样结果。
type SampleResult struct {
	// Text 是拼好的样本正文（不含 prompt 头部）。
	Text string
	// TotalLines 是脱敏后参与聚类的有效行数。
	TotalLines int
	// UsedLines 是最终进入样本的代表行数。
	UsedLines int
	// ClusterTotal 是簇总数，PickedClusters 是实际取用的簇数。
	ClusterTotal   int
	PickedClusters int
	// Summaries 是取用簇的统计（按频次降序）。
	Summaries []ClusterSummary
	// Clusters 是取用簇（含代表行）。
	Clusters []Cluster
}

// BuildSample 对多份日志做"脱敏 → 模板化 → 聚类 → 取 topN"。
//
// 传入内容为空或全是空行时返回零值结果，由调用方判定是否拒绝。
func BuildSample(sources []Source, opt SampleOptions) SampleResult {
	maxLines := opt.MaxLines
	if maxLines <= 0 {
		maxLines = DefaultSampleLines
	}
	if maxLines > MaxSampleLines {
		maxLines = MaxSampleLines
	}
	topN := opt.TopClusters
	if topN <= 0 {
		topN = DefaultTopClusters
	}
	if topN > MaxTopClusters {
		topN = MaxTopClusters
	}
	perCluster := opt.SamplesPerCluster
	if perCluster <= 0 {
		perCluster = DefaultSamplesPerClust
	}
	if perCluster > MaxSamplesPerCluster {
		perCluster = MaxSamplesPerCluster
	}

	aggs := map[string]*clusterAgg{}
	order := 0 // 全局出现序号，用于稳定排序与首次/最近判断
	ipIndex := map[string]int{}
	total := 0

	for _, src := range sources {
		name := sourceName(src)
		text := string(src.Log)
		for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			total++
			order++

			// 顺序不能反：先脱敏，再在脱敏结果上做模板化与聚类。
			masked := sanitizeLine(line)
			tpl := templateLine(masked)
			ts, hasTS := parseLogTimestamp(masked)

			a := aggs[tpl]
			if a == nil {
				a = newClusterAgg(tpl)
				aggs[tpl] = a
			}
			a.count++
			a.sources[name]++
			if hasTS {
				if !a.hasFirstTime || ts.Before(a.firstTime) {
					a.firstTime = ts
					a.hasFirstTime = true
				}
				if !a.hasLastTime || ts.After(a.lastTime) {
					a.lastTime = ts
					a.hasLastTime = true
				}
			}
			if a.firstSeq == 0 {
				a.firstSeq = order
			}

			// 真实 IP 只用于"不同来源数/最高频占比"，绝不出现在结果里。
			lineSeen := map[string]bool{}
			for _, ip := range extractIPs(line) {
				key := ip.String()
				if lineSeen[key] {
					continue
				}
				lineSeen[key] = true
				idx, ok := ipIndex[key]
				if !ok {
					idx = len(ipIndex) + 1
					ipIndex[key] = idx
				}
				a.ipCounts[idx]++
			}

			a.offerSample(masked, order)
		}
	}

	all := make([]*clusterAgg, 0, len(aggs))
	for _, a := range aggs {
		all = append(all, a)
	}
	// 频次降序；同频次按首次出现顺序，保证结果可复现。
	sort.Slice(all, func(i, j int) bool {
		if all[i].count != all[j].count {
			return all[i].count > all[j].count
		}
		return all[i].firstSeq < all[j].firstSeq
	})

	res := SampleResult{TotalLines: total, ClusterTotal: len(all)}
	used := 0
	var b strings.Builder
	for _, a := range all {
		if res.PickedClusters >= topN || used >= maxLines {
			break
		}
		c := a.toCluster(perCluster)
		if len(c.Samples) == 0 {
			continue
		}
		// 预算不够放整簇时只放能放下的部分，不浪费剩余行。
		remain := maxLines - used
		if len(c.Samples) > remain {
			c.Samples = c.Samples[:remain]
		}
		if len(c.Samples) == 0 {
			break
		}
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		idx := res.PickedClusters + 1
		c.Index = idx
		b.WriteString(renderClusterBlock(idx, c))
		used += len(c.Samples)
		res.PickedClusters++
		res.Clusters = append(res.Clusters, c)
		res.Summaries = append(res.Summaries, c.ClusterSummary)
	}
	res.Text = b.String()
	res.UsedLines = used
	return res
}

// BuildSampleFromClusters 用用户选中的簇直接构建样本，跳过全量聚类。
//
// 用于"预处理展示簇 → 用户选择 → 发送给 AI"的交互流程：用户在前端勾选若干簇，
// 后端据此拼接样本正文，保持簇的原始编号与代表行，供 Generate 调模型。
func BuildSampleFromClusters(selected []Cluster) SampleResult {
	res := SampleResult{
		ClusterTotal:   len(selected),
		PickedClusters: len(selected),
		Clusters:       selected,
	}
	var b strings.Builder
	used := 0
	for _, c := range selected {
		idx := c.Index
		if idx <= 0 {
			idx = res.PickedClusters
		}
		res.TotalLines += c.Count
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(renderClusterBlock(idx, c))
		used += len(c.Samples)
		res.Summaries = append(res.Summaries, c.ClusterSummary)
	}
	res.Text = b.String()
	res.UsedLines = used
	return res
}

// clusterAgg 是聚类过程中的累加器。
type clusterAgg struct {
	template string
	count    int
	sources  map[string]int
	ipCounts map[int]int

	firstSeq     int
	hasFirstTime bool
	hasLastTime  bool
	firstTime    time.Time
	lastTime     time.Time

	samples []sampleCandidate
}

type sampleCandidate struct {
	line  string
	score int
	seq   int
}

func newClusterAgg(tpl string) *clusterAgg {
	return &clusterAgg{template: tpl, sources: map[string]int{}, ipCounts: map[int]int{}}
}

// offerSample 只保留"字段最完整"的前 N 条代表行，避免把大文件全留在内存。
func (a *clusterAgg) offerSample(line string, seq int) {
	score := sampleScore(line)
	for _, s := range a.samples {
		if s.line == line {
			return
		}
	}
	cand := sampleCandidate{line: line, score: score, seq: seq}
	a.samples = append(a.samples, cand)
	sort.Slice(a.samples, func(i, j int) bool {
		if a.samples[i].score != a.samples[j].score {
			return a.samples[i].score > a.samples[j].score
		}
		return a.samples[i].seq < a.samples[j].seq
	})
	if len(a.samples) > MaxSamplesPerCluster {
		a.samples = a.samples[:MaxSamplesPerCluster]
	}
}

func (a *clusterAgg) toCluster(perCluster int) Cluster {
	n := perCluster
	if n > len(a.samples) {
		n = len(a.samples)
	}
	if n < 0 {
		n = 0
	}
	c := Cluster{ClusterSummary: ClusterSummary{
		Template:    a.template,
		Count:       a.count,
		DistinctIPs: len(a.ipCounts),
	}}
	if len(a.sources) > 0 {
		c.Sources = make(map[string]int, len(a.sources))
		for k, v := range a.sources {
			c.Sources[k] = v
		}
	}
	if len(a.ipCounts) > 0 {
		top, sum := 0, 0
		for _, v := range a.ipCounts {
			sum += v
			if v > top {
				top = v
			}
		}
		if sum > 0 {
			c.TopIPShare = (top*100 + sum/2) / sum
		}
	}
	if a.hasFirstTime {
		c.FirstSeen = a.firstTime.UTC().Format(time.RFC3339)
	}
	if a.hasLastTime {
		c.LastSeen = a.lastTime.UTC().Format(time.RFC3339)
	}
	for i := 0; i < n; i++ {
		c.Samples = append(c.Samples, a.samples[i].line)
	}
	return c
}

// renderClusterBlock 渲染一个簇的 prompt 片段。
func renderClusterBlock(idx int, c Cluster) string {
	var b strings.Builder
	b.WriteString("【簇 ")
	b.WriteString(itoa(idx))
	b.WriteString("】出现 ")
	b.WriteString(itoa(c.Count))
	b.WriteString(" 次")
	if len(c.Sources) > 0 {
		b.WriteString(" · 来源 ")
		b.WriteString(formatSources(c.Sources))
	}
	if c.FirstSeen != "" || c.LastSeen != "" {
		b.WriteString(" · 首次 ")
		if c.FirstSeen == "" {
			b.WriteString("-")
		} else {
			b.WriteString(c.FirstSeen)
		}
		b.WriteString(" · 最近 ")
		if c.LastSeen == "" {
			b.WriteString("-")
		} else {
			b.WriteString(c.LastSeen)
		}
	}
	if c.DistinctIPs > 0 {
		b.WriteString(" · 来源 IP ")
		b.WriteString(itoa(c.DistinctIPs))
		b.WriteString(" 个（最高频占 ")
		b.WriteString(itoa(c.TopIPShare))
		b.WriteString("%，地址已脱敏）")
	}
	b.WriteString("\n代表行:\n")
	for _, s := range c.Samples {
		b.WriteString("  ")
		b.WriteString(s)
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func formatSources(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"×"+itoa(m[k]))
	}
	return strings.Join(parts, ", ")
}

// sampleScore 衡量"字段完整度"：字段数优先，其次行长（越长越可能带 UA/参数）。
func sampleScore(line string) int {
	return len(strings.Fields(line))*100 + len(line)
}

func sourceName(s Source) string {
	if n := strings.TrimSpace(s.Name); n != "" {
		return n
	}
	if n := filepath.Base(strings.TrimSpace(s.Path)); n != "" && n != "." && n != string(filepath.Separator) {
		return n
	}
	return "log"
}

// extractIPs 从原始行里取出真实 IP，只用于统计来源分布（不落盘、不进 prompt）。
func extractIPs(line string) []netip.Addr {
	var out []netip.Addr
	for _, tok := range reIPCandidate.FindAllString(line, -1) {
		if addr, err := netip.ParseAddr(tok); err == nil {
			out = append(out, addr)
			continue
		}
		if h, p, ok := strings.Cut(tok, ":"); ok && !strings.Contains(p, ":") && isDigits(p) {
			if addr, err := netip.ParseAddr(h); err == nil && addr.Is4() {
				out = append(out, addr)
			}
		}
	}
	return out
}

// ---------- 模板化 ----------

var (
	// 时间戳：nginx/apache 的 [02/Jan/2006:15:04:05 +0800] 与 ISO8601。
	tplNginxTS = regexp.MustCompile(`\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?: [+-]\d{4})?`)
	tplISO     = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	tplSyslog  = regexp.MustCompile(`\b[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}\b`)
	tplUUID    = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	tplURL     = regexp.MustCompile(`\bhttps?://[^\s"'<>]+`)
	// 只把"像文件系统路径"的绝对路径模板化（常见根目录 + ≥1 层），
	// 避免把 nginx 的请求路径（如 /wp-login.php）也吃掉——那是规则的关键信号。
	tplFSPath = regexp.MustCompile(`(^|[\s"'(=])/(?:var|usr|etc|home|root|tmp|opt|srv|proc|sys|dev|run|boot|lib|lib64|bin|sbin)/[^\s"'<>)]*`)
	tplHex    = regexp.MustCompile(`\b(?:0x[0-9a-fA-F]+|[0-9a-fA-F]{8,})\b`)
	tplB64    = regexp.MustCompile(`\b[A-Za-z0-9+/]{40,}={0,2}\b`)
	tplLong   = regexp.MustCompile(`\b[A-Za-z0-9._~+/=\-]{41,}\b`)
	tplNum    = regexp.MustCompile(`\b\d+\b`)
	// HTTP 状态码（combined 日志里引号请求后的三位数字）保留成 <S404>，
	// 否则 404 与 200 会被并进同一簇，失去"错误占比"这一最关键的信息。
	tplHTTPStatus = regexp.MustCompile(`("[^"]*"\s+)(\d{3})(\s+(?:\d+|-))`)
)

// templateLine 把一行脱敏日志压成可归并的模板。
func templateLine(line string) string {
	s := line
	s = tplNginxTS.ReplaceAllString(s, "<TS>")
	s = tplISO.ReplaceAllString(s, "<TS>")
	s = tplSyslog.ReplaceAllString(s, "<TS>")
	s = tplUUID.ReplaceAllString(s, "<UUID>")
	s = tplURL.ReplaceAllString(s, "<URL>")
	s = tplFSPath.ReplaceAllStringFunc(s, func(m string) string {
		// 保留前导分隔符，避免把 "path=/var/x" 变成 "path=<PATH>" 之外还丢空格。
		if len(m) > 0 && (m[0] == ' ' || m[0] == '"' || m[0] == '\'' || m[0] == '(' || m[0] == '=') {
			return string(m[0]) + "<PATH>"
		}
		return "<PATH>"
	})
	s = tplHex.ReplaceAllString(s, "<HEX>")
	s = tplB64.ReplaceAllString(s, "<B64>")
	s = tplLong.ReplaceAllString(s, "<LONG>")
	// 先保护 HTTP 状态码，再做纯数字替换（<S404> 内的数字不会被 \b\d+\b 命中）。
	s = tplHTTPStatus.ReplaceAllString(s, "${1}<S${2}>${3}")
	s = tplNum.ReplaceAllString(s, "<N>")
	return s
}

// parseLogTimestamp 从脱敏行里尽力解析时间；解析不到时返回零值。
func parseLogTimestamp(line string) (time.Time, bool) {
	if m := tplNginxTS.FindString(line); m != "" {
		if t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m); err == nil {
			return t, true
		}
	}
	if m := tplISO.FindString(line); m != "" {
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
			if t, err := time.Parse(layout, m); err == nil {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

func itoa(n int) string { return strconv.Itoa(n) }
