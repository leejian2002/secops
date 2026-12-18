package rulefactory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExtractHTTP200(t *testing.T) {
	lines := []string{
		`127.0.0.1 - - [18/Dec/2026:02:00:01] "GET /api HTTP/1.1" 200 512 "-" "curl/8.0"`,
		`127.0.0.1 - - [18/Dec/2026:02:00:02] "POST /login HTTP/1.1" 404 0 "-" "curl/8.0"`,
		`not an http log line`,
		`127.0.0.1 - - [18/Dec/2026:02:00:03] "GET / HTTP/1.1" 200 - "-" "curl/8.0"`,
	}
	got := ExtractHTTP200(lines)
	if len(got) != 2 {
		t.Fatalf("应只保留 2 行 200，实际 %d:\n%s", len(got), strings.Join(got, "\n"))
	}
	for _, ln := range got {
		if !strings.Contains(ln, `" 200`) {
			t.Fatalf("返回行不含 200 状态码: %s", ln)
		}
	}
}

func TestExtractHTTP200Empty(t *testing.T) {
	got := ExtractHTTP200(nil)
	if len(got) != 0 {
		t.Fatalf("nil 输入应返回空，实际 %d", len(got))
	}
	got = ExtractHTTP200([]string{"no http", "500"})
	if len(got) != 0 {
		t.Fatalf("无 200 行应返回空，实际 %d", len(got))
	}
}

func TestLoadExistingFilters(t *testing.T) {
	dir := t.TempDir()
	content := "[Definition]\nfailregex = ^<HOST> .*GET /wp-login\nignoreregex =\n"
	if err := os.WriteFile(filepath.Join(dir, "test.conf"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	filters, err := LoadExistingFilters(dir)
	if err != nil {
		t.Fatalf("LoadExistingFilters 失败: %v", err)
	}
	if len(filters) != 1 {
		t.Fatalf("应加载 1 个 filter，实际 %d", len(filters))
	}
	f := filters[0]
	if f.Name != "test" {
		t.Fatalf("Name 应为 test，实际 %q", f.Name)
	}
	if !strings.Contains(f.FailRegex, "GET /wp-login") {
		t.Fatalf("FailRegex 解析错误: %q", f.FailRegex)
	}
	if f.compiled == nil {
		t.Fatal("compiled 不应为 nil（合法 filter 应能编译）")
	}

	// filterDir 不存在时返回空切片不报错
	empty, err := LoadExistingFilters(filepath.Join(dir, "nonexistent"))
	if err != nil {
		t.Fatalf("filterDir 不存在不应报错: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("不存在的 filterDir 应返回空，实际 %d", len(empty))
	}
}

func TestLoadExistingFiltersSkipsNoFailRegex(t *testing.T) {
	// apache-common.conf 等是 fail2ban 的公共包含/配置文件，没有 failregex，
	// 必须跳过：否则空正则会匹配任意行，把全部日志误判为已覆盖。
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "real.conf"), []byte("[Definition]\nfailregex = ^<HOST> .*GET /wp-login\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "apache-common.conf"), []byte("[INCLUDES]\nbefore = common.conf\n[DEFAULT]\nlogging = logfile\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	filters, err := LoadExistingFilters(dir)
	if err != nil {
		t.Fatalf("LoadExistingFilters 失败: %v", err)
	}
	if len(filters) != 1 {
		t.Fatalf("应只加载 1 个有 failregex 的 filter，实际 %d: %v", len(filters), filters)
	}
	if filters[0].Name != "real" {
		t.Fatalf("应加载 real，实际 %q", filters[0].Name)
	}
	if filters[0].compiled == nil {
		t.Fatal("real 的 compiled 不应为 nil")
	}
}

func TestFilterUnmatched(t *testing.T) {
	filters := []ExistingFilter{
		{Name: "test", FailRegex: `<HOST> .*GET /wp-login`},
	}
	// 通过 compileFailRegex 编译并填充 compiled 字段
	for i := range filters {
		filters[i].compiled = compileFailRegex(filters[i].FailRegex)
	}
	lines := []string{
		"1.2.3.4 something GET /wp-login",
		"5.6.7.8 different pattern",
	}
	unmatched, matched, skipped := FilterUnmatched(lines, filters)
	if len(matched) != 1 || matched[0] != lines[0] {
		t.Fatalf("第一行应被匹配剔除: matched=%v", matched)
	}
	if len(unmatched) != 1 || unmatched[0] != lines[1] {
		t.Fatalf("第二行应保留为候选: unmatched=%v", unmatched)
	}
	if len(skipped) != 0 {
		t.Fatalf("不应有跳过的 filter: %v", skipped)
	}
}

func TestFilterUnmatchedPythonRegex(t *testing.T) {
	// Python 命名组语法 (?P<name>) 应被降级翻译为 ( 后能编译
	filters := []ExistingFilter{
		{Name: "py", FailRegex: `(?P<host>[0-9.]+) .*GET /api`},
	}
	for i := range filters {
		filters[i].compiled = compileFailRegex(filters[i].FailRegex)
	}
	if filters[0].compiled == nil {
		t.Fatal("Python 命名组应降级翻译后能编译")
	}
	lines := []string{
		"1.2.3.4 GET /api",
		"5.6.7.8 GET /other",
	}
	unmatched, matched, skipped := FilterUnmatched(lines, filters)
	if len(matched) != 1 || matched[0] != lines[0] {
		t.Fatalf("Python 命名组 filter 应匹配第一行: matched=%v", matched)
	}
	if len(unmatched) != 1 || unmatched[0] != lines[1] {
		t.Fatalf("第二行应保留: unmatched=%v", unmatched)
	}
	if len(skipped) != 0 {
		t.Fatalf("不应跳过: %v", skipped)
	}
}

func TestFilterUnmatchedSkipped(t *testing.T) {
	// 反向引用 \1 是 Go RE2 不支持的语法，应编译失败，被跳过
	filters := []ExistingFilter{
		{Name: "bad", FailRegex: `(a)(\1)`},
	}
	for i := range filters {
		filters[i].compiled = compileFailRegex(filters[i].FailRegex)
	}
	if filters[0].compiled != nil {
		t.Fatal("嵌套重复量词应编译失败返回 nil")
	}
	lines := []string{"1.2.3.4 something"}
	unmatched, matched, skipped := FilterUnmatched(lines, filters)
	if len(skipped) != 1 || skipped[0] != "bad" {
		t.Fatalf("跳过的 filter 应包含 bad: %v", skipped)
	}
	if len(matched) != 0 {
		t.Fatalf("被跳过的 filter 不应匹配任何行: %v", matched)
	}
	if len(unmatched) != 1 || unmatched[0] != lines[0] {
		t.Fatalf("被跳过的 filter 对应的行应保留为候选: %v", unmatched)
	}
}

func TestFilterUnmatchedIgnoreRegex(t *testing.T) {
	// ignoreregex 命中的行不应被剔除（既不算 matched 也不算 unmatched）
	filters := []ExistingFilter{
		{Name: "test", FailRegex: `<HOST> .*GET /wp-login`, IgnoreRegex: `^10\.0\.`},
	}
	for i := range filters {
		filters[i].compiled = compileFailRegex(filters[i].FailRegex)
	}
	// ignoreregex 单独编译
	if filters[0].IgnoreRegex != "" {
		ig := compileFailRegex(filters[0].IgnoreRegex)
		if ig != nil {
			filters[0].ignore = ig
		}
	}
	lines := []string{
		"10.0.0.1 GET /wp-login", // 被 ignoreregex 排除
		"1.2.3.4 GET /wp-login",  // 匹配 failregex，剔除
		"5.6.7.8 GET /other",     // 候选
	}
	unmatched, matched, _ := FilterUnmatched(lines, filters)
	if len(matched) != 1 || matched[0] != lines[1] {
		t.Fatalf("第二行应被匹配剔除: matched=%v", matched)
	}
	// 被 ignore 的行不出现在 unmatched 中
	for _, u := range unmatched {
		if u == lines[0] {
			t.Fatalf("被 ignoreregex 排除的行不应出现在 unmatched: %v", unmatched)
		}
	}
	if len(unmatched) != 1 || unmatched[0] != lines[2] {
		t.Fatalf("第三行应保留为候选: unmatched=%v", unmatched)
	}
}

func TestRunPreprocess(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	logContent := strings.Join([]string{
		`1.2.3.4 - - [18/Dec/2026:02:00:01] "GET /wp-login.php HTTP/1.1" 200 100 "-" "curl/8.0"`,
		`5.6.7.8 - - [18/Dec/2026:02:00:02] "POST /login HTTP/1.1" 404 0 "-" "curl/8.0"`,
		`9.9.9.9 - - [18/Dec/2026:02:00:03] "GET /api HTTP/1.1" 200 200 "-" "curl/8.0"`,
	}, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(logContent), 0o644); err != nil {
		t.Fatal(err)
	}
	filterDir := filepath.Join(dir, "filter.d")
	if err := os.MkdirAll(filterDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// filter 覆盖第一条 200 行（GET /wp-login.php）
	filterContent := "[Definition]\nfailregex = ^<HOST> .*GET /wp-login\\.php\n"
	if err := os.WriteFile(filepath.Join(filterDir, "cover.conf"), []byte(filterContent), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := RunPreprocess([]string{logPath}, filterDir)
	if err != nil {
		t.Fatalf("RunPreprocess 失败: %v", err)
	}
	if res.TotalLines != 3 {
		t.Fatalf("TotalLines 应为 3，实际 %d", res.TotalLines)
	}
	if res.HTTP200Lines != 2 {
		t.Fatalf("HTTP200Lines 应为 2，实际 %d", res.HTTP200Lines)
	}
	if res.RemovedByDedup != 1 {
		t.Fatalf("RemovedByDedup 应为 1，实际 %d", res.RemovedByDedup)
	}
	// 新语义：Remaining 保留全部日志行（不限状态码，含被覆盖行），
	// 覆盖信息体现在簇的 MatchedFilter 字段，供前端标识并不可选。
	if len(res.Remaining) != 3 {
		t.Fatalf("Remaining 应为全部 3 行日志，实际 %d:\n%s", len(res.Remaining), strings.Join(res.Remaining, "\n"))
	}
	if !strings.Contains(strings.Join(res.Remaining, "\n"), "wp-login.php") {
		t.Fatalf("Remaining 应包含被现有 filter 覆盖的行（覆盖信息由簇标注）: %v", res.Remaining)
	}
	// 三行模板各成一簇，覆盖行对应的簇应标注 MatchedFilter。
	if len(res.Clusters) != 3 {
		t.Fatalf("应聚出 3 个簇，实际 %d", len(res.Clusters))
	}
	var covered, uncovered int
	for _, cl := range res.Clusters {
		if cl.MatchedFilter == "cover" {
			covered++
		} else if cl.MatchedFilter == "" {
			uncovered++
		}
	}
	if covered != 1 || uncovered != 2 {
		t.Fatalf("应 1 簇被覆盖、2 簇未覆盖: covered=%d uncovered=%d", covered, uncovered)
	}
	if len(res.Sources) != 1 || res.Sources[0] != logPath {
		t.Fatalf("Sources 应包含日志路径: %v", res.Sources)
	}
	if res.RunAt.IsZero() {
		t.Fatal("RunAt 不应为零值")
	}
}

func TestRunPreprocessEmptyLog(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "empty.log")
	if err := os.WriteFile(logPath, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := RunPreprocess([]string{logPath}, filepath.Join(dir, "nofilter"))
	if err != nil {
		t.Fatalf("空日志不应报错: %v", err)
	}
	if res.TotalLines != 0 || res.HTTP200Lines != 0 || len(res.Remaining) != 0 {
		t.Fatalf("空日志应全为 0: %+v", res)
	}
}

func TestRunPreprocessNoFilterDir(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	content := `1.2.3.4 - - [18/Dec/2026:02:00:01] "GET /api HTTP/1.1" 200 100 "-" "curl/8.0"` + "\n"
	if err := os.WriteFile(logPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := RunPreprocess([]string{logPath}, filepath.Join(dir, "nonexistent"))
	if err != nil {
		t.Fatalf("filterDir 不存在不应报错: %v", err)
	}
	if res.HTTP200Lines != 1 {
		t.Fatalf("HTTP200Lines 应为 1，实际 %d", res.HTTP200Lines)
	}
	if res.RemovedByDedup != 0 {
		t.Fatalf("无 filter 时 RemovedByDedup 应为 0，实际 %d", res.RemovedByDedup)
	}
	if len(res.Remaining) != 1 {
		t.Fatalf("无 filter 时全部 200 行应保留，实际 %d", len(res.Remaining))
	}
}

// 确保 PreprocessResult 可被 JSON 序列化（API 层需要）。
func TestPreprocessResultJSON(t *testing.T) {
	res := PreprocessResult{
		TotalLines:     1,
		HTTP200Lines:   1,
		RemovedByDedup: 0,
		Remaining:      []string{"line"},
		Sources:        []string{"/a.log"},
		RunAt:          time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	if !strings.Contains(string(b), "total_lines") || !strings.Contains(string(b), "remaining") {
		t.Fatalf("JSON 字段名不符: %s", b)
	}
}
