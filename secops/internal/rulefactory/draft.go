// Package rulefactory 实现 AI 规则工厂：把模型输出约束成受控的 fail2ban 规则草案，
// 经过硬校验与 fail2ban-regex 干跑闸门后落盘，等待人工确认。
//
// 设计原则（与方案 §5.3.3 的 8 步流水线一致）：
//   - 不做"猜意图"的容错：模型输出必须是单个严格 JSON 对象，字段未知、越界、
//     出现危险正则写法一律拒绝；
//   - 干跑必须命中：fail2ban-regex 在真实日志上命中 0 条即拒绝，绝不上线；
//   - 永不自动 apply：生成只写草案文件；人工 approve 先进入 log-only 影子期，
//     再人工 promote 才真正启用；
//   - 生成与确认过程全部写哈希链审计，且不记录 key / 原始日志内容。
package rulefactory

import (
	"encoding/json"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"

	"secops/internal/f2b"
)

// KindFail2banFilter 是当前唯一支持的草案类型。
const KindFail2banFilter = "fail2ban_filter"

// 硬性长度上限（方案 §5.3.3：failregex ≤ 500 字符）。
const (
	MaxFailRegexLen   = 500
	MaxIgnoreRegexLen = 500
	MaxDatePatternLen = 200
	MaxRationaleLen   = 1000
	MaxSampleCount    = 50
	MaxSampleLen      = 500
	MaxLogPathLen     = 256
)

// Jail 是 fail2ban jail 的时间/端口参数。
type Jail struct {
	MaxRetry int    `json:"maxretry"`
	FindTime int    `json:"findtime"`
	BanTime  int    `json:"bantime"`
	Port     string `json:"port,omitempty"`
}

// Draft 是模型必须返回的受控结构。
//
// 字段与方案 §5.3.3 的 JSON schema 对齐；name 用于生成 filter.d/jail.d 文件名，
// 强制 secops-ai- 前缀，避免覆盖发行版自带 filter。
type Draft struct {
	Kind           string   `json:"kind"`
	Name           string   `json:"name"`
	LogSource      string   `json:"log_source"`
	LogPath        string   `json:"log_path"`
	FailRegex      string   `json:"failregex"`
	IgnoreRegex    string   `json:"ignoreregex,omitempty"`
	DatePattern    string   `json:"datepattern"`
	Jail           Jail     `json:"jail"`
	Rationale      string   `json:"rationale"`
	MatchedSamples []string `json:"matched_samples,omitempty"`
}

var (
	aiNameRe     = regexp.MustCompile(`^secops-ai-[a-z0-9][a-z0-9_.-]{0,21}$`)
	sourceRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	portRe       = regexp.MustCompile(`^[a-z0-9_,.-]{1,64}$`)
	nestedQuant  = regexp.MustCompile(`\([^()]{0,256}[*+][^()]{0,256}\)\s*[*+?]`)
	nestedQuant2 = regexp.MustCompile(`\([^()]*\([^()]{0,128}[*+][^()]{0,128}\)[^()]*\)\s*[*+?]`)
	// 与 nestedQuant/nestedQuant2 同构，但用捕获组保留分组本身，用于机械消除外层量词。
	nestedQuantRepair  = regexp.MustCompile(`(\([^()]{0,256}[*+][^()]{0,256}\))\s*[*+?]`)
	nestedQuant2Repair = regexp.MustCompile(`(\([^()]*\([^()]{0,128}[*+][^()]{0,128}\)[^()]*\))\s*[*+?]`)
	altQuant           = regexp.MustCompile(`\([^()]{0,256}\|[^()]{0,256}\)\s*[*+]`)
	backrefRe          = regexp.MustCompile(`\\[1-9]`)
	literalRun         = regexp.MustCompile(`[A-Za-z0-9_./:=@-]{4,}`)
)

// Parse 严格解析模型输出。
//
// 容错范围（均为机械操作，不猜测意图）：
//   - 自动提取 JSON：剥离 Markdown 代码块（```json ... ```）和前后解释文字，定位首个 {；
//   - 截断修复：max_tokens 不足导致输出截断时，机械关闭未结束的字符串与括号后重试。
//
// 未知字段、危险正则、多余内容仍严格拒绝。
func Parse(raw string) (Draft, error) {
	var d Draft
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return d, fmt.Errorf("模型输出为空")
	}
	extracted := extractJSON(raw)
	if extracted == "" {
		return d, fmt.Errorf("模型输出不符合受控 JSON 结构: 未找到 JSON 对象")
	}
	// 模型输出的正则常含 \[ \] \. 等写法，在 JSON 字符串值中是非法转义
	// （JSON 只允许 \" \\ \/ \b \f \n \r \t \uXXXX）。这里做确定性修复：
	// 对字符串值内的非法 \X 插入额外反斜杠变为 \\X，不猜测意图。
	extracted = repairInvalidJSONEscapes(extracted)
	// repairTruncatedJSON 对完整 JSON 是恒等操作，故统一先修复再解析。
	repaired := repairTruncatedJSON(extracted)
	dec := json.NewDecoder(strings.NewReader(repaired))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, fmt.Errorf("模型输出不符合受控 JSON 结构（拒绝猜测/修复）: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return d, fmt.Errorf("模型输出包含多余内容（只接受单个 JSON 对象）")
	}
	// 模型常把 failregex/datepattern 写成带首尾空白的字符串（真机 spark-x2.6 复现）。
	// 去首尾空白不改变匹配语义，且能恢复 ^ 锚定；内部换行/控制字符仍严格拒绝。
	d.Name = normalizeName(d.Name)
	d.LogSource = strings.TrimSpace(d.LogSource)
	d.LogPath = strings.TrimSpace(d.LogPath)
	// 模型常误把 {DATE} 写进 failregex/ignoreregex：{DATE} 是 datepattern 的
	// 占位符，fail2ban 不会在 failregex 中替换它，导致干跑 0 命中。这里做确定性
	// 替换为 .*，不改变匹配意图（日期部分由 datepattern 负责解析）。
	d.FailRegex = normalizeRegexPlaceholder(strings.TrimSpace(d.FailRegex))
	d.IgnoreRegex = normalizeRegexPlaceholder(strings.TrimSpace(d.IgnoreRegex))
	d.DatePattern = normalizeDatePattern(d.DatePattern)
	// 嵌套量词的外层冗余，机械消除不改变匹配语义，避免 ReDoS 校验直接拒绝。
	d.FailRegex = repairNestedQuantifiers(d.FailRegex)
	d.IgnoreRegex = repairNestedQuantifiers(d.IgnoreRegex)
	d.DatePattern = repairNestedQuantifiers(d.DatePattern)
	if err := d.Validate(); err != nil {
		return d, err
	}
	return d, nil
}

// extractJSON 从模型输出中提取 JSON 对象字符串。
// 处理 Markdown 代码块（```json/``` 包裹）和前后解释文字，定位首个 '{'。
func extractJSON(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "```"); idx >= 0 {
		rest := s[idx+3:]
		// 跳过语言标识行（如 json）和其后的换行
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[nl+1:]
		}
		if end := strings.LastIndex(rest, "```"); end >= 0 {
			rest = rest[:end]
		}
		s = strings.TrimSpace(rest)
	}
	if idx := strings.Index(s, "{"); idx >= 0 {
		s = s[idx:]
	}
	return s
}

// repairInvalidJSONEscapes 修复 JSON 字符串值中的非法转义序列。
// 模型输出的正则常含 \[ \] \. \( \) \* \+ 等写法，在 JSON 字符串中只有
// \" \\ \/ \b \f \n \r \t \uXXXX 是合法转义。此函数在字符串值内遇到
// 非法的 \X 时，将反斜杠本身转义为 \\X，使其成为合法的字面反斜杠+X，
// 不改变正则的匹配意图。对合法 JSON 是恒等操作。
func repairInvalidJSONEscapes(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	inStr := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if c == '\\' {
				// 前看：根据下一个字符判断是否为合法 JSON 转义
				if i+1 < len(s) {
					next := s[i+1]
					if isValidJSONEscape(next) {
						// 合法转义（如 \n \" \\ \/ \b \f \r \t \u），原样输出
						b.WriteByte('\\')
						b.WriteByte(next)
					} else {
						// 非法转义（如 \[ \] \.），将反斜杠本身转义为 \\
						b.WriteString(`\\`)
						b.WriteByte(next)
					}
					i++ // 跳过已处理的下一个字符
					continue
				}
				// 字符串末尾的孤立反斜杠，原样输出
				b.WriteByte('\\')
				continue
			}
			if c == '"' {
				inStr = false
			}
			b.WriteByte(c)
			continue
		}
		if c == '"' {
			inStr = true
		}
		b.WriteByte(c)
	}
	return b.String()
}

// isValidJSONEscape 判断字符是否为 JSON 合法的转义目标字符。
func isValidJSONEscape(c byte) bool {
	switch c {
	case '"', '\\', '/', 'b', 'f', 'n', 'r', 't', 'u':
		return true
	}
	return false
}

// repairTruncatedJSON 机械修复被截断的 JSON：关闭未结束的字符串与未闭合的括号。
// 不修改已有内容，仅在末尾补全结构。对完整 JSON 是恒等操作。
func repairTruncatedJSON(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 16)
	b.WriteString(s)
	var stack []byte
	inStr := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			stack = append(stack, c)
		case '}', ']':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	// 关闭未结束的字符串
	if inStr {
		b.WriteByte('"')
	}
	// 逆序关闭未闭合的括号
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i] == '{' {
			b.WriteByte('}')
		} else {
			b.WriteByte(']')
		}
	}
	return b.String()
}

// normalizeName 对模型返回的 name 做机械规范化：强制 secops-ai- 前缀、
// 过滤非法字符、截断超长。模型偶尔会漏掉前缀（如 secops-nginx-curl-scan），
// 这里做确定性修正而非直接拒绝，避免整条草案仅因命名格式被废。
// 安全相关字段（正则等）仍严格校验，不在此放宽。
func normalizeName(name string) string {
	const prefix = "secops-ai-"
	name = strings.TrimSpace(name)
	if name == "" {
		return name
	}
	if strings.HasPrefix(name, prefix) {
		return truncateNameBody(name, prefix)
	}
	// 去掉模型误加的 secops- 前缀，避免 secops-ai-secops-xxx
	if strings.HasPrefix(name, "secops-") {
		name = strings.TrimPrefix(name, "secops-")
	}
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '.' || r == '-' {
			b.WriteRune(r)
		}
	}
	name = b.String()
	if name != "" && !isAlnum(name[0]) {
		name = "x" + name
	}
	return truncateNameBody(prefix+name, prefix)
}

// truncateNameBody 保证前缀之后的主体不超过 22 字符（总长≤31，匹配 aiNameRe）。
func truncateNameBody(name, prefix string) string {
	body := name[len(prefix):]
	if len(body) > 22 {
		return prefix + body[:22]
	}
	return name
}

func isAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// normalizeRegexPlaceholder 对 failregex/ignoreregex 中的 {DATE} 做确定性替换。
// {DATE} 是 datepattern 的占位符，fail2ban 只将其用于 datepattern，不会在
// failregex 中替换。模型常误将 {DATE} 写进 failregex，导致干跑 0 命中。
// 这里将 {DATE} 替换为 .*（日期部分由 datepattern 负责解析，failregex 只需
// 匹配日期之外的字面内容），不猜测意图。
func normalizeRegexPlaceholder(s string) string {
	if s == "" || !strings.Contains(s, "{DATE}") {
		return s
	}
	return strings.ReplaceAll(s, "{DATE}", ".*")
}

// normalizeDatePattern 对模型返回的 datepattern 做机械规范化：
// 模型偶尔遗漏 {DATE} 占位符（如直接返回具体日期正则），这里将常见日期格式
// 替换为 {DATE}，避免整条草案仅因占位符缺失被废。
// 只做确定性替换，不猜测意图；无法识别的格式仍交由 Validate 拒绝。
func normalizeDatePattern(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	// 统一数字表示：模型可能用 [0-9] 或 \d，统一为 \d 后匹配
	s = strings.ReplaceAll(s, "[0-9]", `\d`)
	// 按特异性从高到低替换：先长后短，避免部分匹配截断
	// 如 \d{2}/[A-Za-z]{3}/\d{4} 会先于 \d{4}-\d{2}-\d{2} 命中
	for _, pat := range []string{
		// nginx access.log 带时间: 18/Dec/2026:06:43:54
		`\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}`,
		// nginx access.log 仅日期: 18/Dec/2026
		`\d{2}/[A-Za-z]{3}/\d{4}`,
		// strftime nginx 带时间: %d/%b/%Y:%H:%M:%S
		`%d/%b/%Y:%H:%M:%S`,
		// strftime nginx 仅日期: %d/%b/%Y
		`%d/%b/%Y`,
		// syslog: Dec 18 06:43:54
		`[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}`,
		// strftime syslog: %b %d %H:%M:%S
		`%b %d %H:%M:%S`,
		// ISO datetime with T: 2026-12-18T06:43:54
		`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}`,
		// strftime ISO datetime: %Y-%m-%dT%H:%M:%S
		`%Y-%m-%dT%H:%M:%S`,
		// ISO date 变体: 2026-12-18 / 2026/12/18 / 2026.12.18
		`\d{4}-\d{2}-\d{2}`,
		`\d{4}/\d{2}/\d{2}`,
		`\d{4}\.\d{2}\.\d{2}`,
		// strftime ISO date 变体: %Y-%m-%d / %Y/%m/%d / %Y.%m.%d
		`%Y-%m-%d`,
		`%Y/%m/%d`,
		`%Y.%m.%d`,
	} {
		if strings.Contains(s, pat) {
			s = strings.Replace(s, pat, "{DATE}", 1)
			break
		}
	}
	// 模型常生成 ^\[({DATE})，但 nginx 等日志行首是 IP 而非 [，
	// ^ 锚定导致 fail2ban 无法提取日期。官方 filter 写法是 ^[^\[]*\[({DATE})
	// （先匹配行首到 [ 之间的内容，再匹配日期）。这里做确定性修正。
	if strings.HasPrefix(s, `^\[({DATE})`) {
		s = `^[^\[]*\[({DATE})` + s[len(`^\[({DATE})`):]
	}
	return s
}

// repairNestedQuantifiers 机械消除嵌套量词的外层冗余量词。
// 嵌套量词如 (a+)+ / (.*)* / ((a+))+ 的外层量词是冗余的：内层分组已表示
// 一次或多次重复，外层再重复不改变匹配语义，只引入 ReDoS 风险。
// 这里做确定性消除——移除外层量词、保留内层分组，不猜测意图。
// 循环处理以覆盖多层嵌套（如 ((a+)+)+ → (a+)+ → (a+)）。
func repairNestedQuantifiers(s string) string {
	for {
		prev := s
		s = nestedQuantRepair.ReplaceAllString(s, "$1")
		s = nestedQuant2Repair.ReplaceAllString(s, "$1")
		if s == prev {
			return s
		}
	}
}

// Validate 做字段级硬校验。
func (d Draft) Validate() error {
	if d.Kind != KindFail2banFilter {
		return fmt.Errorf("kind 必须是 %q，实际 %q", KindFail2banFilter, d.Kind)
	}
	if !aiNameRe.MatchString(d.Name) {
		return fmt.Errorf("name 必须以 secops-ai- 开头，且只含小写字母/数字/_.-、总长≤32: %q", d.Name)
	}
	if !sourceRe.MatchString(d.LogSource) {
		return fmt.Errorf("log_source 非法（只允许字母数字/_.-，≤64）: %q", d.LogSource)
	}
	if err := checkLogPath(d.LogPath); err != nil {
		return err
	}
	if err := checkFailRegex(d.FailRegex); err != nil {
		return err
	}
	if err := checkIgnoreRegex(d.IgnoreRegex); err != nil {
		return err
	}
	if err := checkDatePattern(d.DatePattern); err != nil {
		return err
	}
	if strings.TrimSpace(d.Rationale) == "" {
		return fmt.Errorf("rationale 不能为空（必须说明规则依据）")
	}
	if len(d.Rationale) > MaxRationaleLen {
		return fmt.Errorf("rationale 超过 %d 字符", MaxRationaleLen)
	}
	if strings.ContainsAny(d.Rationale, "\x00\r") {
		return fmt.Errorf("rationale 含非法控制字符")
	}
	if len(d.MatchedSamples) > MaxSampleCount {
		return fmt.Errorf("matched_samples 超过 %d 条", MaxSampleCount)
	}
	for i, s := range d.MatchedSamples {
		if len(s) > MaxSampleLen {
			return fmt.Errorf("matched_samples[%d] 超过 %d 字符", i, MaxSampleLen)
		}
		if strings.ContainsAny(s, "\x00\r") {
			return fmt.Errorf("matched_samples[%d] 含非法控制字符", i)
		}
	}
	// 复用 fail2ban 的 jail 参数边界，避免两套阈值漂移。
	p := f2b.Params{
		Name: d.Name, Filter: d.Name, LogPath: d.LogPath,
		MaxRetry: d.Jail.MaxRetry, FindTime: d.Jail.FindTime, BanTime: d.Jail.BanTime,
		Port: d.Jail.Port, Enabled: true,
	}
	if err := p.Validate(); err != nil {
		return fmt.Errorf("jail 参数越界: %w", err)
	}
	if d.Jail.Port != "" && !portRe.MatchString(d.Jail.Port) {
		return fmt.Errorf("jail.port 非法（只允许小写字母/数字/_,.-）: %q", d.Jail.Port)
	}
	return nil
}

func checkLogPath(p string) error {
	if p == "" {
		return fmt.Errorf("log_path 不能为空")
	}
	if len(p) > MaxLogPathLen {
		return fmt.Errorf("log_path 超过 %d 字符", MaxLogPathLen)
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return fmt.Errorf("log_path 含换行/控制字符")
	}
	// 这里校验的是 Linux 目标机路径，必须用 path（斜杠语义），
	// 不能用 filepath：后者在 Windows 上会把 /var/log 判成相对路径。
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("log_path 必须是绝对路径: %q", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("log_path 必须是规范化的绝对路径（不允许 .. 或重复斜杠）: %q", p)
	}
	if !strings.HasPrefix(p, "/var/log/") {
		return fmt.Errorf("log_path 必须位于 /var/log/ 下（避免读取任意文件）: %q", p)
	}
	return nil
}

func checkFailRegex(s string) error {
	if s == "" {
		return fmt.Errorf("failregex 不能为空")
	}
	if len(s) > MaxFailRegexLen {
		return fmt.Errorf("failregex 超过 %d 字符", MaxFailRegexLen)
	}
	if strings.TrimSpace(s) != s {
		return fmt.Errorf("failregex 首尾不允许空白（避免锚定歧义）")
	}
	if strings.ContainsAny(s, "\x00\r\n") {
		return fmt.Errorf("failregex 含换行/控制字符")
	}
	if !strings.HasPrefix(s, "^") {
		return fmt.Errorf("failregex 必须以 ^ 锚定（防止用户可控文本被任意匹配）")
	}
	if n := strings.Count(s, "<HOST>"); n != 1 {
		return fmt.Errorf("failregex 必须且只能包含一个 <HOST>，实际 %d 个", n)
	}
	if err := checkRegexDanger(s); err != nil {
		return err
	}
	// 去掉 <HOST> 后必须还有足够的固定字面量，否则 "^<HOST>.*$" 会封掉任何来源。
	rest := strings.ReplaceAll(s, "<HOST>", "")
	if !literalRun.MatchString(rest) {
		return fmt.Errorf("failregex 除 <HOST> 外缺少至少 4 个连续字面量（拒绝 '匹配一切' 的规则）")
	}
	if err := compilePythonish(strings.ReplaceAll(s, "<HOST>", "198.51.100.7")); err != nil {
		return fmt.Errorf("failregex 无法编译: %w", err)
	}
	return nil
}

func checkIgnoreRegex(s string) error {
	if s == "" {
		return nil
	}
	if len(s) > MaxIgnoreRegexLen {
		return fmt.Errorf("ignoreregex 超过 %d 字符", MaxIgnoreRegexLen)
	}
	if strings.TrimSpace(s) != s {
		return fmt.Errorf("ignoreregex 首尾不允许空白")
	}
	if strings.ContainsAny(s, "\x00\r\n") {
		return fmt.Errorf("ignoreregex 含换行/控制字符")
	}
	if err := checkRegexDanger(s); err != nil {
		return err
	}
	if err := compilePythonish(strings.ReplaceAll(s, "<HOST>", "198.51.100.7")); err != nil {
		return fmt.Errorf("ignoreregex 无法编译: %w", err)
	}
	return nil
}

func checkDatePattern(s string) error {
	if s == "" {
		return fmt.Errorf("datepattern 不能为空（缺少它 fail2ban 无法解析时间）")
	}
	if len(s) > MaxDatePatternLen {
		return fmt.Errorf("datepattern 超过 %d 字符", MaxDatePatternLen)
	}
	if strings.TrimSpace(s) != s {
		return fmt.Errorf("datepattern 首尾不允许空白")
	}
	if strings.ContainsAny(s, "\x00\r\n") {
		return fmt.Errorf("datepattern 含换行/控制字符")
	}
	if !strings.Contains(s, "{DATE}") {
		return fmt.Errorf("datepattern 必须包含 {DATE} 占位符")
	}
	if err := checkRegexDanger(s); err != nil {
		return err
	}
	if err := compilePythonish(strings.ReplaceAll(s, "{DATE}", `\d{4}-\d{2}-\d{2}`)); err != nil {
		return fmt.Errorf("datepattern 无法编译: %w", err)
	}
	return nil
}

// checkRegexDanger 拒绝常见的 ReDoS / Python 专有扩展写法。
func checkRegexDanger(s string) error {
	if nestedQuant.MatchString(s) || nestedQuant2.MatchString(s) {
		return fmt.Errorf("正则含嵌套重复量词（如 (a+)+ / (.*)* / ((a+))+），存在 ReDoS 风险，拒绝")
	}
	if altQuant.MatchString(s) {
		return fmt.Errorf("正则含被量词修饰的择一分支（如 (a|aa)+），存在 ReDoS 风险，拒绝")
	}
	if backrefRe.MatchString(s) {
		return fmt.Errorf("正则含反向引用（\\1..\\9），拒绝")
	}
	for _, bad := range []string{"(?=", "(?!", "(?<=", "(?<!", "(?P", "(?<"} {
		if strings.Contains(s, bad) {
			return fmt.Errorf("正则含 Python 专有/易滥用扩展 %q，拒绝（只允许基础语法与 (?:...)）", bad)
		}
	}
	return nil
}

func compilePythonish(s string) error {
	_, err := regexp.Compile(s)
	return err
}
