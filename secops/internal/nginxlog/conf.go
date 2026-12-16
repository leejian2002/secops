// conf.go 负责"看懂" nginx 配置：include 展开、log_format/access_log 定位、
// 以及在 server 块里插入我们那一行 access_log。
//
// 只解析本功能需要的最小语法（词 / { / } / ;），不追求成为完整的 nginx 解析器：
// 认不出来的内容按普通词处理，宁可少改也不猜着改。
package nginxlog

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	// DefaultLogPath 是 scanwatch 与 fail2ban 模板约定的日志路径。
	DefaultLogPath = "/var/log/nginx/access.secops.log"
	// DefaultFormatName 是 log_format 名（fail2ban 正则按字段顺序写死，改名等于让规则失效）。
	DefaultFormatName = "secops"
	// DefaultConfPath 是主流发行版的 nginx 主配置。
	DefaultConfPath = "/etc/nginx/nginx.conf"

	// confFileName 是我们自己写的 http 上下文片段，固定名字便于幂等与回滚。
	confFileName = "secops-access-log.conf"
	// managedMark 用来识别"这个文件是 secops 写的"。
	managedMark = "secops-managed"
)

// LogFormatFields 是期望的 secops 格式。
// 字段顺序是契约：scanwatch.ParseLine 与 fail2ban 的 nginx-secops-* 正则都按它取数。
const LogFormatFields = `$remote_addr - $remote_user [$time_local] "$request" ` +
	`$status $body_bytes_sent "$http_referer" "$http_user_agent" ` +
	`rt=$request_time urt=$upstream_response_time`

// ---------- 语法树 ----------

type token struct {
	kind  byte // 'w' 词；'{' '}' ';' 单字符
	text  string
	start int
	end   int
}

// confNode 是一个块或一条语句。
//
// 语句：Name Args ... ;（Block=false，End 指向 ';' 之后）
// 块：  Name Args ... { ... }（Block=true，End 指向 '{' 之后，Close 指向 '}' 之后）
type confNode struct {
	Name  string
	Args  []string
	Block bool

	Start int
	End   int
	Close int

	LineEnd int // 语句结尾所在行的下一行起始偏移（插入用）

	Nodes []*confNode
}

// tokenizeConf 切词并跳过注释；引号内的内容去掉引号（log_format 的值就是带引号的字符串）。
func tokenizeConf(src string) []token {
	var out []token
	i := 0
	for i < len(src) {
		switch c := src[i]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '{' || c == '}' || c == ';':
			out = append(out, token{kind: c, text: string(c), start: i, end: i + 1})
			i++
		case c == '"' || c == '\'':
			quote := c
			start := i
			i++
			var b strings.Builder
			for i < len(src) {
				if src[i] == '\\' && i+1 < len(src) {
					b.WriteByte(src[i+1])
					i += 2
					continue
				}
				if src[i] == quote {
					i++
					break
				}
				b.WriteByte(src[i])
				i++
			}
			out = append(out, token{kind: 'w', text: b.String(), start: start, end: i})
		default:
			start := i
			for i < len(src) {
				d := src[i]
				if d == ' ' || d == '\t' || d == '\r' || d == '\n' ||
					d == '{' || d == '}' || d == ';' || d == '#' {
					break
				}
				i++
			}
			out = append(out, token{kind: 'w', text: src[start:i], start: start, end: i})
		}
	}
	return out
}

// parseConf 把配置文本解析成语法树。花括号不配平时也尽量给出可用的树，不 panic。
func parseConf(src string) *confNode {
	root := &confNode{Block: true, End: len(src), Close: len(src)}
	stack := []*confNode{root}
	var cur []token

	flushStmt := func(end int) {
		if len(cur) == 0 {
			return
		}
		n := &confNode{Name: cur[0].text, Start: cur[0].start, End: end, LineEnd: lineEndOf(src, end)}
		for _, a := range cur[1:] {
			n.Args = append(n.Args, a.text)
		}
		parent := stack[len(stack)-1]
		parent.Nodes = append(parent.Nodes, n)
		cur = nil
	}

	for _, t := range tokenizeConf(src) {
		switch t.kind {
		case ';':
			flushStmt(t.end)
		case '{':
			n := &confNode{Block: true, Start: t.start, End: t.end}
			if len(cur) > 0 {
				n.Name = cur[0].text
				n.Start = cur[0].start
				for _, a := range cur[1:] {
					n.Args = append(n.Args, a.text)
				}
			}
			parent := stack[len(stack)-1]
			parent.Nodes = append(parent.Nodes, n)
			stack = append(stack, n)
			cur = nil
		case '}':
			if len(stack) > 1 {
				n := stack[len(stack)-1]
				n.Close = t.end
				stack = stack[:len(stack)-1]
			}
			cur = nil
		default:
			cur = append(cur, t)
		}
	}
	flushStmt(len(src))
	return root
}

func lineEndOf(src string, pos int) int {
	if pos > len(src) {
		pos = len(src)
	}
	if i := strings.IndexByte(src[pos:], '\n'); i >= 0 {
		return pos + i + 1
	}
	return len(src)
}

// indentAt 取 pos 所在行的前导空白，插入新行时沿用同一缩进。
func indentAt(src string, pos int) string {
	start := strings.LastIndexByte(src[:pos], '\n') + 1
	i := start
	for i < len(src) && (src[i] == ' ' || src[i] == '\t') {
		i++
	}
	return src[start:i]
}

// ---------- 配置分析 ----------

// serverSite 是一个 server 块，以及它自己直接写的 access_log。
type serverSite struct {
	file   string
	node   *confNode
	access []*confNode
}

// layout 是从 nginx.conf 出发、沿 include 展开后得到的"我们关心的配置全貌"。
type layout struct {
	confPath string
	confDir  string
	logPath  string // secops 日志路径，用来判断"是不是我们自己加的"

	src map[string]string // 文件 → 原文（插入时用）

	formats   map[string][]string // log_format 名 → 字段
	formatSrc map[string]string   // log_format 名 → 定义所在文件

	httpHasOurLog  bool // http 层已经有 access.secops.log
	httpHasFileLog bool // http 层已经有"写文件"的 access_log（不是 off）
	httpOnlyOff    bool // http 层出现过 access_log off

	servers     []*serverSite
	includeDirs []string // http 上下文的 include 目录候选（conf.d 等）

	warnings []string
	seen     map[string]bool
}

func isOurFile(path string) bool { return filepath.Base(path) == confFileName }

// analyzeLayout 从主配置出发解析 include 图。
func analyzeLayout(confPath, logPath string) (*layout, error) {
	src, err := os.ReadFile(confPath)
	if err != nil {
		return nil, fmt.Errorf("读不到 nginx 主配置 %s: %w", confPath, err)
	}
	l := &layout{
		confPath:  confPath,
		confDir:   filepath.Dir(confPath),
		logPath:   logPath,
		src:       map[string]string{confPath: string(src)},
		formats:   map[string][]string{},
		formatSrc: map[string]string{},
		seen:      map[string]bool{confPath: true},
	}
	root := parseConf(string(src))
	var http *confNode
	for _, n := range root.Nodes {
		if n.Block && n.Name == "http" {
			http = n
			break
		}
	}
	if http == nil {
		return nil, fmt.Errorf("%s 里没有 http { } 块，无法确定 log_format / access_log 的上下文", confPath)
	}
	l.walkHTTP(confPath, http)
	return l, nil
}

// walkHTTP 遍历"处于 http 上下文"的节点；include 进来的文件继续按 http 上下文处理。
func (l *layout) walkHTTP(file string, node *confNode) {
	for _, n := range node.Nodes {
		switch {
		case !n.Block && n.Name == "include":
			l.walkInclude(file, n)
		case !n.Block && n.Name == "log_format":
			// log_format <name> <字段...>
			if len(n.Args) < 2 || isOurFile(file) {
				continue
			}
			name := n.Args[0]
			if _, ok := l.formats[name]; !ok {
				l.formats[name] = append([]string(nil), n.Args[1:]...)
				l.formatSrc[name] = file
			}
		case !n.Block && n.Name == "access_log":
			if isOurFile(file) || len(n.Args) == 0 {
				continue
			}
			switch n.Args[0] {
			case "off":
				l.httpOnlyOff = true
			case l.logPath:
				l.httpHasOurLog = true
				l.httpHasFileLog = true
			default:
				l.httpHasFileLog = true
			}
		case n.Block && n.Name == "server":
			l.servers = append(l.servers, &serverSite{file: file, node: n, access: directAccessLog(n)})
		}
	}
}

// walkInclude 展开 include 通配符，并把文件内容按当前（http）上下文继续遍历。
func (l *layout) walkInclude(file string, n *confNode) {
	for _, pat := range n.Args {
		// 目录先记下来：conf.d 为空也是正常状态（空目录匹配不到文件），
		// 但只要 include 规则在，它就是可写 http 片段的位置。
		l.noteIncludeDir(pat)
		matches := expandInclude(pat, l.confDir)
		if len(matches) == 0 {
			if !strings.ContainsAny(pat, "*?[") {
				l.warnf("%s 里的 include %s 指向的文件不存在（跳过）", file, pat)
			}
			continue
		}
		for _, f := range matches {
			if l.seen[f] {
				continue
			}
			l.seen[f] = true
			b, err := os.ReadFile(f)
			if err != nil {
				l.warnf("读不到 include 文件 %s：%v（跳过）", f, err)
				continue
			}
			l.src[f] = string(b)
			l.walkHTTP(f, parseConf(string(b)))
		}
	}
}

// expandInclude 把 include 通配符展开成文件列表（相对路径按主配置目录解析）。
func expandInclude(pat, confDir string) []string {
	p := pat
	if !filepath.IsAbs(p) {
		p = filepath.Join(confDir, p)
	}
	matches, err := filepath.Glob(p)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range matches {
		// 点文件 nginx 不会加载（glob(3) 默认跳过 "." 开头），我们也不碰：
		// 否则会把备份文件当成配置再改一遍。
		if strings.HasPrefix(filepath.Base(m), ".") {
			continue
		}
		st, statErr := os.Stat(m)
		if statErr != nil || st.IsDir() {
			continue
		}
		out = append(out, filepath.Clean(m))
	}
	sort.Strings(out)
	return out
}

// noteIncludeDir 记录"能放新 *.conf 的 http 上下文目录"，优先 conf.d。
func (l *layout) noteIncludeDir(pat string) {
	base := filepath.Base(pat)
	if base != "*.conf" && base != "*" {
		return
	}
	dir := filepath.Dir(pat)
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(l.confDir, dir)
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return
	}
	for _, d := range l.includeDirs {
		if d == dir {
			return
		}
	}
	l.includeDirs = append(l.includeDirs, dir)
}

// pickIncludeDir 选一个"往里放 *.conf 就会被 http 上下文加载"的目录。
// conf.d 优先；sites-enabled 这类站点目录放最后，避免把日志配置混进站点文件里。
func (l *layout) pickIncludeDir() string {
	fallback := ""
	for _, d := range l.includeDirs {
		switch filepath.Base(d) {
		case "conf.d":
			return d
		case "modules-enabled", "modules-available", "sites-available", "snippets":
			continue
		}
		if fallback == "" {
			fallback = d
		}
	}
	return fallback
}

func (l *layout) warnf(format string, args ...any) {
	l.warnings = append(l.warnings, fmt.Sprintf(format, args...))
}

// directAccessLog 取一个 server 块自己直接写的 access_log（不含 location 里的）。
func directAccessLog(n *confNode) []*confNode {
	var out []*confNode
	for _, c := range n.Nodes {
		if !c.Block && c.Name == "access_log" && len(c.Args) > 0 {
			out = append(out, c)
		}
	}
	return out
}

// formatKey 把字段列表归一化成可比较的字符串。
func formatKey(args []string) string {
	return normalizeFormat(strings.Join(args, " "))
}

// formatKeyOf 把常量格式串按同样的规则归一化。
func formatKeyOf(fields string) string { return normalizeFormat(fields) }

// normalizeFormat 去掉引号（nginx 里引号只是语法分隔符）并合并空白，
// 这样"跨行写的单引号格式"与"一行写的双引号格式"能判定为等价。
func normalizeFormat(s string) string {
	s = strings.NewReplacer(`"`, "", `'`, "").Replace(s)
	return strings.Join(strings.Fields(s), " ")
}

// ---------- 改动计划 ----------

// fileChange 是一次文件改动（内容级），回滚直接写回 Old。
type fileChange struct {
	Path    string
	Old     []byte
	New     []byte
	Existed bool
	Delete  bool
	Note    string
}

// planInfo 是需要展示给用户的计划信息。
type planInfo struct {
	ConfFile       string
	ConfFileAction string // created|updated|removed|none
	FormatExisting bool
	FormatWarning  string
	ServerFiles    []string
	Warnings       []string
}

// planChanges 计算"要让 access.secops.log 有数据"所需的全部改动，不落盘。
func planChanges(l *layout, o Options) ([]fileChange, planInfo, error) {
	info := planInfo{Warnings: append([]string(nil), l.warnings...)}
	formatName := o.FormatName
	logPath := l.logPath

	formatArgs, hasFormat := l.formats[formatName]
	if hasFormat {
		info.FormatExisting = true
		if formatKey(formatArgs) != formatKeyOf(LogFormatFields) {
			info.FormatWarning = fmt.Sprintf(
				"本机已有 log_format %s（%s），但字段与 secops 期望的不同；保留你的定义、不重复定义，"+
					"scanwatch 与 fail2ban 的 nginx 规则可能取不到字段", formatName, l.formatSrc[formatName])
			info.Warnings = append(info.Warnings, info.FormatWarning)
		}
	}

	// http 层追加一份，给"没有自己写 access_log 的 server"兜底；已有就不重复加。
	addHTTPAccess := false
	if l.httpOnlyOff {
		// access_log off 会取消同层的所有 access_log，此时再加也不会生效，还会改变日志策略。
		info.Warnings = append(info.Warnings,
			"http 层的 access_log 是 off，跳过在 http 层追加（不改你的日志策略）；只处理自己写了 access_log 的 server")
	} else if l.httpHasFileLog && !l.httpHasOurLog {
		addHTTPAccess = true
	}

	dir := l.pickIncludeDir()
	if dir == "" && !hasFormat {
		return nil, info, fmt.Errorf(
			"在 %s 里找不到可放 http 上下文片段的 include 目录（如 conf.d/*.conf）："+
				"无法安全写入 log_format %s。请先在 http { } 里加 include，或手工补：log_format %s '%s';",
			l.confPath, formatName, formatName, LogFormatFields)
	}
	if dir == "" && addHTTPAccess {
		info.Warnings = append(info.Warnings,
			"找不到 conf.d 这类 http 上下文目录，未在 http 层追加 access_log；只有自己写了 access_log 的 server 会写 secops 日志")
		addHTTPAccess = false
	}

	var changes []fileChange
	if dir != "" {
		confFile := filepath.Join(dir, confFileName)
		info.ConfFile = confFile
		needContent := !hasFormat || addHTTPAccess
		var b strings.Builder
		b.WriteString("# " + managedMark + "：由 secops 安装/部署自动生成，重复部署会按需重写，请勿手工编辑\n")
		b.WriteString("# 只加日志：log_format 属 http 上下文；http 层的 access_log 只对没自己写 access_log 的 server 生效\n")
		if !hasFormat {
			fmt.Fprintf(&b, "log_format %s '%s';\n", formatName, LogFormatFields)
		}
		if addHTTPAccess {
			fmt.Fprintf(&b, "access_log %s %s;\n", logPath, formatName)
		}
		desired := b.String()

		old, err := os.ReadFile(confFile)
		switch {
		case err == nil && string(old) == desired:
			info.ConfFileAction = "none"
		case err == nil && !needContent:
			// 之前写过、现在不再需要（用户已自行定义）→ 删掉自己那份，避免重复定义。
			changes = append(changes, fileChange{Path: confFile, Old: old, Existed: true, Delete: true, Note: "移除已不需要的片段"})
			info.ConfFileAction = "removed"
		case err == nil:
			changes = append(changes, fileChange{Path: confFile, Old: old, New: []byte(desired), Existed: true, Note: "更新片段"})
			info.ConfFileAction = "updated"
		case os.IsNotExist(err) && needContent:
			changes = append(changes, fileChange{Path: confFile, New: []byte(desired), Note: "新建片段"})
			info.ConfFileAction = "created"
		case os.IsNotExist(err):
			info.ConfFileAction = "none"
		default:
			return nil, info, fmt.Errorf("读不到 %s：%w", confFile, err)
		}
	}

	// server 块：只给"自己已经写了 access_log（不是 off）"的 server 追加，绝不覆盖。
	type insertion struct {
		at   int
		text string
	}
	perFile := map[string][]insertion{}
	for _, s := range l.servers {
		if len(s.access) == 0 {
			// 没有自己的 access_log → 继承 http 层（我们已在 http 层追加）；
			// 此时在 server 层加反而会盖掉原来继承到的 access.log。
			continue
		}
		hasOur, hasFile := false, false
		var last *confNode
		for _, a := range s.access {
			if a.Args[0] == logPath {
				hasOur = true
			}
			if a.Args[0] != "off" {
				hasFile = true
				last = a
			}
		}
		if hasOur {
			continue
		}
		if !hasFile {
			info.Warnings = append(info.Warnings,
				fmt.Sprintf("%s 里的 server 只写了 access_log off，跳过（不改变你的日志策略）", s.file))
			continue
		}
		src := l.src[s.file]
		text := indentAt(src, last.Start) + "access_log " + logPath + " " + formatName + ";\n"
		at := last.LineEnd
		if at >= len(src) && !strings.HasSuffix(src, "\n") {
			text = "\n" + text
		}
		perFile[s.file] = append(perFile[s.file], insertion{at: at, text: text})
	}

	for file, list := range perFile {
		sort.Slice(list, func(i, j int) bool { return list[i].at > list[j].at })
		src := l.src[file]
		out := src
		for _, ins := range list {
			at := ins.at
			if at > len(out) {
				at = len(out)
			}
			out = out[:at] + ins.text + out[at:]
		}
		changes = append(changes, fileChange{
			Path: file, Old: []byte(src), New: []byte(out), Existed: true,
			Note: fmt.Sprintf("追加 %d 处 access_log", len(list)),
		})
		info.ServerFiles = append(info.ServerFiles, file)
	}
	sort.Strings(info.ServerFiles)

	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	return changes, info, nil
}
