package rulefactory

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/f2b"
	"secops/internal/llm"
)

func validDraft() Draft {
	return Draft{
		Kind:        KindFail2banFilter,
		Name:        "secops-ai-nginx-scan",
		LogSource:   "nginx",
		LogPath:     "/var/log/nginx/access.log",
		FailRegex:   `^<HOST> - - \[.*\] "GET /wp-login\.php HTTP/[0-9.]+" (?:404|403)`,
		DatePattern: `^[^\[]*\[({DATE})`,
		Jail:        Jail{MaxRetry: 5, FindTime: 600, BanTime: 3600, Port: "http,https"},
		Rationale:   "检测 wp-login 探测请求，只匹配 4xx",
	}
}

func TestParseValid(t *testing.T) {
	b, _ := json.Marshal(validDraft())
	d, err := Parse(string(b))
	if err != nil {
		t.Fatalf("合法草案不应被拒绝: %v", err)
	}
	if d.Name != "secops-ai-nginx-scan" {
		t.Fatalf("解析结果错误: %+v", d)
	}
}

func TestParseTrimsSurroundingWhitespace(t *testing.T) {
	d := validDraft()
	d.FailRegex = "  " + d.FailRegex + " \n"
	d.DatePattern = " " + d.DatePattern + " "
	d.LogPath = " " + d.LogPath + " "
	b, _ := json.Marshal(d)
	got, err := Parse(string(b))
	if err != nil {
		t.Fatalf("首尾空白应被规范化后通过: %v", err)
	}
	want := validDraft()
	if got.FailRegex != want.FailRegex || got.DatePattern != want.DatePattern || got.LogPath != want.LogPath {
		t.Fatalf("规范化结果不对: %+v", got)
	}
}

func TestParseNormalizesDatePattern(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"strftime ISO", `%Y-%m-%d`, `{DATE}`},
		{"strftime slash", `%Y/%m/%d`, `{DATE}`},
		{"strftime dot", `%Y.%m.%d`, `{DATE}`},
		{"regex ISO", `\d{4}-\d{2}-\d{2}`, `{DATE}`},
		{"regex slash", `\d{4}/\d{2}/\d{2}`, `{DATE}`},
		{"regex dot", `\d{4}\.\d{2}\.\d{2}`, `{DATE}`},
		{"nginx strftime", `%d/%b/%Y:%H:%M:%S`, `{DATE}`},
		{"nginx strftime 仅日期", `%d/%b/%Y`, `{DATE}`},
		{"nginx regex 带时间", `\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}`, `{DATE}`},
		{"nginx regex 仅日期", `\d{2}/[A-Za-z]{3}/\d{4}`, `{DATE}`},
		{"nginx 带前缀后缀", `^\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2})`, `^[^\[]*\[({DATE})`},
		{"nginx 用 [0-9] 字符类", `[0-9]{2}/[A-Za-z]{3}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2}`, `{DATE}`},
		{"syslog regex", `[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}`, `{DATE}`},
		{"strftime syslog", `%b %d %H:%M:%S`, `{DATE}`},
		{"ISO datetime T", `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}`, `{DATE}`},
		{"strftime ISO datetime T", `%Y-%m-%dT%H:%M:%S`, `{DATE}`},
		{"已含占位符不变", `^[^\[]*\[({DATE})`, `^[^\[]*\[({DATE})`},
		{"无法识别仍拒绝", `^%Y`, ``},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := validDraft()
			d.DatePattern = c.in
			b, _ := json.Marshal(d)
			got, err := Parse(string(b))
			if c.want == "" {
				if err == nil || !strings.Contains(err.Error(), "{DATE}") {
					t.Fatalf("应因缺 {DATE} 被拒绝，实际 %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("不应被拒绝: %v", err)
			}
			if got.DatePattern != c.want {
				t.Fatalf("datepattern 规范化结果不对: got %q want %q", got.DatePattern, c.want)
			}
		})
	}
}

func TestParseNormalizesRegexPlaceholder(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"failregex 含 {DATE}", `^<HOST> - - \[({DATE}) \+0800\] "HEAD /phpMyAdmin-`, `^<HOST> - - \[(.*) \+0800\] "HEAD /phpMyAdmin-`},
		{"failregex 无 {DATE} 不变", `^<HOST> - - \[.*\] "GET /wp-login\.php" 404`, `^<HOST> - - \[.*\] "GET /wp-login\.php" 404`},
		{"ignoreregex 含 {DATE}", `^<HOST> \[({DATE})\]`, `^<HOST> \[(.*)\]`},
		{"空串不变", ``, ``},
		{"多个 {DATE}", `^<HOST> {DATE} {DATE}`, `^<HOST> .* .*`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := normalizeRegexPlaceholder(c.in)
			if got != c.want {
				t.Fatalf("normalizeRegexPlaceholder 结果不对: got %q want %q", got, c.want)
			}
		})
	}
}

func TestParseNormalizesDatePatternAnchor(t *testing.T) {
	// 模型生成 ^\[({DATE}) 时，应被修正为官方写法 ^[^\[]*\[({DATE})
	d := validDraft()
	d.DatePattern = `^\[({DATE})`
	b, _ := json.Marshal(d)
	got, err := Parse(string(b))
	if err != nil {
		t.Fatalf("不应被拒绝: %v", err)
	}
	want := `^[^\[]*\[({DATE})`
	if got.DatePattern != want {
		t.Fatalf("datepattern 锚点修正不对: got %q want %q", got.DatePattern, want)
	}
}

func TestParseRejectsUnknownField(t *testing.T) {
	b := []byte(`{
		"kind":"fail2ban_filter","name":"secops-ai-x","log_source":"nginx",
		"log_path":"/var/log/nginx/access.log",
		"failregex":"^<HOST> - 1 \"GET /wp-login.php\" 404",
		"datepattern":"^[^\\[]*\\[({DATE})",
		"jail":{"maxretry":5,"findtime":600,"bantime":3600},
		"rationale":"x","unknown_field":"boom"
	}`)
	if _, err := Parse(string(b)); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("未知字段必须拒绝，实际 %v", err)
	}
}

func TestParseAcceptsMarkdownFence(t *testing.T) {
	d := validDraft()
	b, _ := json.Marshal(d)
	raw := "```json\n" + string(b) + "\n```"
	got, err := Parse(raw)
	if err != nil {
		t.Fatalf("Markdown 代码块应自动提取 JSON 并接受: %v", err)
	}
	if got.Name != d.Name {
		t.Fatalf("提取结果错误: %+v", got)
	}
}

func TestParseRepairsTruncatedJSON(t *testing.T) {
	d := validDraft()
	b, _ := json.Marshal(d)
	// 模拟 max_tokens 不足导致输出截断：砍掉末尾 20 字符
	truncated := string(b)[:len(b)-20]
	got, err := Parse(truncated)
	if err != nil {
		t.Fatalf("截断的 JSON 应机械修复后接受: %v", err)
	}
	if got.Name != d.Name {
		t.Fatalf("修复结果错误: %+v", got)
	}
}

func TestParseRepairsTruncatedJSONInFence(t *testing.T) {
	d := validDraft()
	b, _ := json.Marshal(d)
	truncated := string(b)[:len(b)-15]
	raw := "```json\n" + truncated + "\n```"
	got, err := Parse(raw)
	if err != nil {
		t.Fatalf("代码块内截断 JSON 应修复后接受: %v", err)
	}
	if got.Name != d.Name {
		t.Fatalf("修复结果错误: %+v", got)
	}
}

func TestParseRepairsInvalidJSONEscapes(t *testing.T) {
	// 模型输出正则中含 \[ \] \. 等写法，在 JSON 字符串值中是非法转义。
	// repairInvalidJSONEscapes 应将其修复为 \\[ \\] \\. 并正常解析。
	raw := `{
	  "kind":"fail2ban_filter",
	  "name":"secops-ai-nginx-scan",
	  "log_source":"nginx",
	  "log_path":"/var/log/nginx/access.log",
	  "failregex":"^<HOST> - - \[.*\] \"GET /wp-login\.php HTTP/[0-9.]+\" (?:404|403)",
	  "datepattern":"^[^\[]*\[({DATE})",
	  "jail":{"maxretry":5,"findtime":600,"bantime":3600},
	  "rationale":"检测 wp-login 探测请求，只匹配 4xx"
	}`
	d, err := Parse(raw)
	if err != nil {
		t.Fatalf("含非法 JSON 转义的模型输出应被修复后接受: %v", err)
	}
	if d.FailRegex != `^<HOST> - - \[.*\] "GET /wp-login\.php HTTP/[0-9.]+" (?:404|403)` {
		t.Fatalf("failregex 修复结果错误: %q", d.FailRegex)
	}
	if d.DatePattern != `^[^\[]*\[({DATE})` {
		t.Fatalf("datepattern 修复结果错误: %q", d.DatePattern)
	}
}

func TestParseRepairsNestedQuantifiers(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"单层嵌套量词", `^<HOST> - GET /(a+)+$`, `^<HOST> - GET /(a+)$`},
		{"星号嵌套量词", `^<HOST> - GET /(.*)*$`, `^<HOST> - GET /(.*)$`},
		{"双层嵌套量词", `^<HOST> - GET /((a+))+$`, `^<HOST> - GET /((a+))$`},
		{"多层嵌套量词", `^<HOST> - GET /((a+)+)+$`, `^<HOST> - GET /((a+))$`},
		{"无嵌套不变", `^<HOST> - GET /wp-login\.php$`, `^<HOST> - GET /wp-login\.php$`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := repairNestedQuantifiers(c.in)
			if got != c.want {
				t.Fatalf("repairNestedQuantifiers 结果不对: got %q want %q", got, c.want)
			}
		})
	}
}

func TestParseRejectsDangerousRegex(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Draft)
		want string
	}{
		{"嵌套量词", func(d *Draft) { d.FailRegex = `^<HOST> - GET /(a+)+$"` }, "嵌套重复量词"},
		{"双层嵌套量词", func(d *Draft) { d.FailRegex = `^<HOST> - GET /((a+))+$"` }, "嵌套重复量词"},
		{"择一分支量词", func(d *Draft) { d.FailRegex = `^<HOST> - GET /(a|aa)+$"` }, "择一分支"},
		{"反向引用", func(d *Draft) { d.FailRegex = `^<HOST> - GET /\1$"` }, "反向引用"},
		{"环视", func(d *Draft) { d.FailRegex = `^<HOST> - GET (?=x).*$"` }, "扩展"},
		{"匹配一切", func(d *Draft) { d.FailRegex = `^<HOST>.*$` }, "匹配一切"},
		{"未锚定", func(d *Draft) { d.FailRegex = `<HOST> - GET /wp-login` }, "锚定"},
		{"没有HOST", func(d *Draft) { d.FailRegex = `^1\.2\.3\.4 - GET /wp-login` }, "<HOST>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := validDraft()
			c.mut(&d)
			if err := d.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("应拒绝（含 %q），实际 %v", c.want, err)
			}
		})
	}
}

func TestValidateBounds(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Draft)
		ok   bool
	}{
		{"合法基线", func(*Draft) {}, true},
		{"maxretry=0", func(d *Draft) { d.Jail.MaxRetry = 0 }, false},
		{"maxretry=101", func(d *Draft) { d.Jail.MaxRetry = 101 }, false},
		{"findtime=5", func(d *Draft) { d.Jail.FindTime = 5 }, false},
		{"bantime=30", func(d *Draft) { d.Jail.BanTime = 30 }, false},
		{"log 在 /var/log 外", func(d *Draft) { d.LogPath = "/etc/passwd" }, false},
		{"log 含 ..", func(d *Draft) { d.LogPath = "/var/log/../etc/passwd" }, false},
		{"datepattern 缺 {DATE}", func(d *Draft) { d.DatePattern = `^\d{4}` }, false},
		{"name 无前缀", func(d *Draft) { d.Name = "nginx-scan" }, false},
		{"bad kind", func(d *Draft) { d.Kind = "nft_rules" }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := validDraft()
			c.mut(&d)
			err := d.Validate()
			if (err == nil) != c.ok {
				t.Fatalf("期望 ok=%v，实际 err=%v", c.ok, err)
			}
		})
	}
}

func TestSanitizeLog(t *testing.T) {
	in := strings.Join([]string{
		`1.2.3.4 - - [01/Jan/2026:00:00:00 +0800] "GET /x?token=abc123 HTTP/1.1" 404 12 "-" "curl"`,
		`2001:db8::42 - admin@example.com "Authorization: Bearer abcdef"`,
	}, "\n")
	out, n := SanitizeLog(in, 10)
	if n != 2 {
		t.Fatalf("行数错误: %d", n)
	}
	for _, bad := range []string{"1.2.3.4", "2001:db8::42", "admin@example.com", "abc123", "abcdef"} {
		if strings.Contains(out, bad) {
			t.Errorf("脱敏后仍含 %q:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, "198.51.100.7") || !strings.Contains(out, "user@example.com") {
		t.Errorf("脱敏占位符缺失:\n%s", out)
	}
	// 行数上限
	out2, n2 := SanitizeLog(strings.Repeat("x\n", 500), 3)
	if n2 != 3 || strings.Count(out2, "\n") != 2 {
		t.Fatalf("行数上限未生效: n=%d out=%q", n2, out2)
	}
}

func TestGenerateSuccess(t *testing.T) {
	body, _ := json.Marshal(validDraft())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + jsonString(string(body)) + `}}]}`))
	}))
	defer srv.Close()
	client, err := llm.New(srv.URL, "stub-model", "stub-key", time.Second, 256)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	lg, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	gateCalls := 0
	rec, err := Generate(context.Background(), Options{
		Client: client, Audit: lg, StateDir: dir, Actor: "test",
		Now: func() time.Time { return time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC) },
		DryRun: func(logPath, filterFile string) (f2b.DryRunResult, error) {
			gateCalls++
			if logPath != "/tmp/sample.log" {
				t.Fatalf("干跑日志路径错误: %s", logPath)
			}
			b, _ := os.ReadFile(filterFile)
			if !strings.Contains(string(b), "failregex = ^<HOST>") {
				t.Fatalf("临时 filter 内容错误:\n%s", b)
			}
			return f2b.DryRunResult{Matched: 3, Missed: 10}, nil
		},
	}, Input{
		LogSource: "nginx", LogPath: "/var/log/nginx/access.log",
		Log:           []byte("1.2.3.4 - - \"GET /wp-login.php HTTP/1.1\" 404"),
		DryRunLogPath: "/tmp/sample.log",
	})
	if err != nil {
		t.Fatalf("生成失败: %v", err)
	}
	if gateCalls != 1 {
		t.Fatalf("干跑应执行 1 次，实际 %d", gateCalls)
	}
	if rec.Status != StatusPending || rec.Gate.Matched != 3 || !rec.Gate.Passed {
		t.Fatalf("记录状态错误: %+v", rec)
	}
	if _, err := LoadRecord(dir, rec.ID); err != nil {
		t.Fatalf("草案未落盘: %v", err)
	}
	auditBytes, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if !strings.Contains(string(auditBytes), "ai.draft") || !strings.Contains(string(auditBytes), rec.ID) {
		t.Fatalf("审计未写入:\n%s", auditBytes)
	}
}

func TestGenerateRejectsMalformedOutput(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"not a json"}}]}`))
	}))
	defer srv.Close()
	rec, err := generateWithServer(t, srv.URL)
	var rej *RejectedError
	if !errors.As(err, &rej) {
		t.Fatalf("格式错误应返回 RejectedError，实际 %v", err)
	}
	if rec.Status != StatusRejected || !strings.Contains(rec.Error, "拒绝") {
		t.Fatalf("拒绝记录错误: %+v", rec)
	}
}

func TestGenerateRejectsDangerousRule(t *testing.T) {
	d := validDraft()
	d.FailRegex = `^<HOST> - GET /\1$`
	body, _ := json.Marshal(d)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + jsonString(string(body)) + `}}]}`))
	}))
	defer srv.Close()
	rec, err := generateWithServer(t, srv.URL)
	var rej *RejectedError
	if !errors.As(err, &rej) {
		t.Fatalf("危险规则应返回 RejectedError，实际 %v", err)
	}
	if rec.Status != StatusRejected || !strings.Contains(rec.Error, "反向引用") {
		t.Fatalf("危险规则拒绝原因错误: %+v", rec)
	}
}

func TestGenerateRejectsZeroMatch(t *testing.T) {
	body, _ := json.Marshal(validDraft())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + jsonString(string(body)) + `}}]}`))
	}))
	defer srv.Close()
	client, err := llm.New(srv.URL, "stub", "key", time.Second, 256)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := Generate(context.Background(), Options{
		Client: client, StateDir: t.TempDir(), Actor: "test",
		DryRun: func(string, string) (f2b.DryRunResult, error) {
			return f2b.DryRunResult{Matched: 0, Missed: 5}, nil
		},
	}, Input{
		LogSource: "nginx", LogPath: "/var/log/nginx/access.log",
		Log:           []byte(`1.2.3.4 - - "GET /wp-login.php HTTP/1.1" 404`),
		DryRunLogPath: "/tmp/sample.log",
	})
	var rej *RejectedError
	if !errors.As(err, &rej) {
		t.Fatalf("命中 0 条应返回 RejectedError，实际 %v", err)
	}
	if rec.Status != StatusRejected || !strings.Contains(rec.Error, "命中 0 条") {
		t.Fatalf("命中 0 条拒绝原因错误: %+v", rec)
	}
}

func TestGenerateRateLimited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"quota"}}`))
	}))
	defer srv.Close()
	rec, err := generateWithServer(t, srv.URL)
	if err == nil || !strings.Contains(err.Error(), "模型调用失败") {
		t.Fatalf("限流应作为模型调用失败返回，实际 %v", err)
	}
	if rec.Status != StatusRejected {
		t.Fatalf("限流也应落 rejected 记录: %+v", rec)
	}
}

func TestGenerateTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(`{"choices":[]}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	client, _ := llm.New(srv.URL, "m", "k", 40*time.Millisecond, 128)
	_, err := Generate(context.Background(), Options{
		Client: client, StateDir: dir, Actor: "test",
		DryRun: func(string, string) (f2b.DryRunResult, error) { return f2b.DryRunResult{Matched: 1}, nil },
	}, Input{LogSource: "nginx", LogPath: "/var/log/nginx/access.log", Log: []byte("x")})
	if err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatalf("超时应返回明确错误，实际 %v", err)
	}
}

// TestGenerateClusterPromptAndAudit 验证生成链路使用聚类样本：
// prompt 头部有统计、记录里有簇统计、审计只记计数与哈希（不记原始行）。
func TestGenerateClusterPromptAndAudit(t *testing.T) {
	body, _ := json.Marshal(validDraft())
	var gotPrompt string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		gotPrompt = string(raw)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + jsonString(string(body)) + `}}]}`))
	}))
	defer srv.Close()
	client, err := llm.New(srv.URL, "stub", "key", time.Second, 256)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	lg, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	nginx := strings.Join([]string{
		`1.2.3.4 - - "GET /wp-login.php HTTP/1.1" 404 12`,
		`2.2.2.2 - - "GET /wp-login.php HTTP/1.1" 404 12`,
		`3.3.3.3 - - "GET /index.html HTTP/1.1" 200 1024`,
	}, "\n")
	sshd := `Failed password for root from 5.5.5.5 port 40000 ssh2`
	rec, err := Generate(context.Background(), Options{
		Client: client, Audit: lg, StateDir: dir, Actor: "test",
		DryRun: func(string, string) (f2b.DryRunResult, error) {
			return f2b.DryRunResult{Matched: 2, Missed: 2}, nil
		},
	}, Input{
		Hint: "只匹配探测",
		Sources: []Source{
			{Name: "nginx", Path: "/var/log/nginx/access.log", Log: []byte(nginx)},
			{Name: "sshd", Path: "/var/log/secure", Log: []byte(sshd)},
		},
		DryRunLogPath: "/tmp/sample.log",
	})
	if err != nil {
		t.Fatalf("生成失败: %v", err)
	}
	if rec.TotalLines != 4 || rec.ClusterTotal != 3 || rec.ClusterPicked != 3 {
		t.Fatalf("聚类统计未落记录: total=%d clusters=%d picked=%d", rec.TotalLines, rec.ClusterTotal, rec.ClusterPicked)
	}
	if len(rec.Clusters) != 3 || len(rec.Clusters[0].Template) == 0 {
		t.Fatalf("记录缺少簇摘要: %+v", rec.Clusters)
	}
	for _, want := range []string{"共 4 行，3 个簇", "以下按频次取 top 3", "来源 nginx", "来源 sshd", "198.51.100.7"} {
		if !strings.Contains(gotPrompt, want) {
			t.Fatalf("prompt 缺少 %q:\n%s", want, gotPrompt)
		}
	}
	for _, bad := range []string{"1.2.3.4", "5.5.5.5"} {
		if strings.Contains(gotPrompt, bad) {
			t.Fatalf("prompt 泄露真实 IP %q", bad)
		}
	}
	auditBytes, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	auditText := string(auditBytes)
	for _, want := range []string{`"total_lines"`, `"clusters"`, `"clusters_picked"`, rec.ID} {
		if !strings.Contains(auditText, want) {
			t.Fatalf("审计缺少 %q:\n%s", want, auditText)
		}
	}
	for _, bad := range []string{"1.2.3.4", "5.5.5.5", "wp-login"} {
		if strings.Contains(auditText, bad) {
			t.Fatalf("审计不应记录原始行内容 %q:\n%s", bad, auditText)
		}
	}
}

// TestJailRenderShadowAndLive：影子期/正式期的 jail 预览必须与真实写入一致：
// 影子期 dummy 不封禁、正式期 nftables-multiport，且都显式按文件读日志
// （Debian 全局 backend=systemd 会忽略 logpath）。
func TestJailRenderShadowAndLive(t *testing.T) {
	d := validDraft()
	shadow, err := RenderJail(d, BanActionShadow, time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("影子期 jail 渲染失败: %v", err)
	}
	live, err := RenderJail(d, BanActionLive, time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("正式期 jail 渲染失败: %v", err)
	}
	for _, c := range []struct {
		text   string
		action string
	}{{shadow, BanActionShadow}, {live, BanActionLive}} {
		if !strings.Contains(c.text, "banaction = "+c.action) {
			t.Errorf("jail 未写入 banaction=%s:\n%s", c.action, c.text)
		}
		if !strings.Contains(c.text, "backend  = "+BanBackend) {
			t.Errorf("jail 未显式设置 backend=%s（Debian 会忽略 logpath）:\n%s", BanBackend, c.text)
		}
		if !strings.Contains(c.text, "logpath  = "+d.LogPath) {
			t.Errorf("jail 未写入 logpath:\n%s", c.text)
		}
	}
}

func generateWithServer(t *testing.T, url string) (Record, error) {
	t.Helper()
	client, err := llm.New(url, "stub", "key", time.Second, 256)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	return Generate(context.Background(), Options{
		Client: client, StateDir: dir, Actor: "test",
		DryRun: func(string, string) (f2b.DryRunResult, error) {
			return f2b.DryRunResult{Matched: 1, Missed: 2}, nil
		},
	}, Input{
		LogSource: "nginx", LogPath: "/var/log/nginx/access.log",
		Log:           []byte(`1.2.3.4 - - "GET /wp-login.php HTTP/1.1" 404`),
		DryRunLogPath: "/tmp/sample.log",
	})
}

func TestConfirmEntersShadow(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	f2bDir := t.TempDir()

	// 桩 fail2ban-client：让 f2b.Apply 的配置校验（fail2ban-client -t）通过。
	bin := t.TempDir()
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	var stub string
	if runtime.GOOS == "windows" {
		stub = "@exit /b 0\r\n"
		if err := os.WriteFile(filepath.Join(bin, "fail2ban-client.bat"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	} else {
		stub = "#!/bin/sh\nexit 0\n"
		if err := os.WriteFile(filepath.Join(bin, "fail2ban-client"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	dryLog := filepath.Join(dir, "dryrun.log")
	if err := os.WriteFile(dryLog, []byte("log line\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := Record{
		ID:         NewID(now),
		CreatedAt:  now,
		UpdatedAt:  now,
		Actor:      "test",
		Status:     StatusPending,
		Draft:      validDraft(),
		FilterText: "[Definition]\nfailregex = ^<HOST> - -",
		DryRunLog:  dryLog,
	}
	if err := SaveRecord(dir, rec); err != nil {
		t.Fatalf("保存 pending 草案失败: %v", err)
	}

	lg, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.F2B.FilterDir = f2bDir
	cfg.F2B.JailDir = f2bDir

	opt := Options{
		StateDir: dir,
		Audit:    lg,
		Actor:    "test",
		Now:      func() time.Time { return now },
		DryRun: func(string, string) (f2b.DryRunResult, error) {
			return f2b.DryRunResult{Matched: 3, Missed: 1}, nil
		},
	}

	got, err := Confirm(cfg, opt, rec.ID, "tester", 30)
	if err != nil {
		t.Fatalf("Confirm 失败: %v", err)
	}
	if got.Status != StatusShadow {
		t.Fatalf("状态应为 shadow，实际 %s", got.Status)
	}
	if got.ApprovedAt == nil || !got.ApprovedAt.Equal(now) {
		t.Fatalf("ApprovedAt 应为 %s，实际 %v", now, got.ApprovedAt)
	}
	if got.ShadowUntil == nil {
		t.Fatal("ShadowUntil 不应为空")
	}
	wantUntil := now.Add(30 * time.Minute)
	if !got.ShadowUntil.Equal(wantUntil) {
		t.Fatalf("ShadowUntil 应为 %s，实际 %s", wantUntil, got.ShadowUntil)
	}
}

func TestConfirmRegistersCustomTemplate(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	f2bDir := t.TempDir()

	// 桩 fail2ban-client
	bin := t.TempDir()
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	var stub string
	if runtime.GOOS == "windows" {
		stub = "@exit /b 0\r\n"
		if err := os.WriteFile(filepath.Join(bin, "fail2ban-client.bat"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	} else {
		stub = "#!/bin/sh\nexit 0\n"
		if err := os.WriteFile(filepath.Join(bin, "fail2ban-client"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	dryLog := filepath.Join(dir, "dryrun.log")
	if err := os.WriteFile(dryLog, []byte("log line\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := Record{
		ID:         NewID(now),
		CreatedAt:  now,
		UpdatedAt:  now,
		Actor:      "test",
		Status:     StatusPending,
		Draft:      validDraft(),
		FilterText: "[Definition]\nfailregex = ^<HOST> - -",
		DryRunLog:  dryLog,
	}
	if err := SaveRecord(dir, rec); err != nil {
		t.Fatalf("保存 pending 草案失败: %v", err)
	}

	lg, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.F2B.FilterDir = f2bDir
	cfg.F2B.JailDir = f2bDir

	opt := Options{
		StateDir: dir,
		Audit:    lg,
		Actor:    "test",
		Now:      func() time.Time { return now },
		DryRun: func(string, string) (f2b.DryRunResult, error) {
			return f2b.DryRunResult{Matched: 3, Missed: 1}, nil
		},
	}

	if _, err := Confirm(cfg, opt, rec.ID, "tester", 30); err != nil {
		t.Fatalf("Confirm 失败: %v", err)
	}

	// 验证模板 store 中包含生成的规则
	store, err := f2b.LoadTemplateStore(dir)
	if err != nil {
		t.Fatalf("加载模板 store 失败: %v", err)
	}
	found := false
	for _, ct := range store.Custom {
		if ct.Name == rec.Draft.Name {
			found = true
			if ct.FilterText != rec.FilterText {
				t.Fatalf("FilterText 应为 %q，实际 %q", rec.FilterText, ct.FilterText)
			}
			if !ct.Enabled {
				t.Fatal("模板应为启用状态")
			}
		}
	}
	if !found {
		t.Fatalf("模板列表中应包含 %s，实际 Custom: %+v", rec.Draft.Name, store.Custom)
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// stubFail2banClient 在 PATH 前置一个桩 fail2ban-client，使 f2b.Apply 的配置校验通过。
func stubFail2banClient(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	var stub string
	if runtime.GOOS == "windows" {
		stub = "@exit /b 0\r\n"
		if err := os.WriteFile(filepath.Join(bin, "fail2ban-client.bat"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	} else {
		stub = "#!/bin/sh\nexit 0\n"
		if err := os.WriteFile(filepath.Join(bin, "fail2ban-client"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestPromoteExpiredShadow 验证 promoteExpired 能将影子期已到期的记录自动转正式封禁。
// 这是 Watch 在每次 tick 中始终执行的核心逻辑，不依赖 cfg.AI.DailyAt 是否配置。
func TestPromoteExpiredShadow(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	f2bDir := t.TempDir()
	stubFail2banClient(t)

	dryLog := filepath.Join(dir, "dryrun.log")
	if err := os.WriteFile(dryLog, []byte("log line\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 构造一条影子期已过期的记录：ShadowUntil 在过去。
	shadowUntil := now.Add(-1 * time.Hour)
	rec := Record{
		ID:          NewID(now),
		CreatedAt:   now.Add(-2 * time.Hour),
		UpdatedAt:   now.Add(-1 * time.Hour),
		Actor:       "test",
		Status:      StatusShadow,
		Draft:       validDraft(),
		FilterText:  "[Definition]\nfailregex = ^<HOST> - -",
		DryRunLog:   dryLog,
		ShadowUntil: &shadowUntil,
	}
	if err := SaveRecord(dir, rec); err != nil {
		t.Fatalf("保存 shadow 草案失败: %v", err)
	}

	lg, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.F2B.FilterDir = f2bDir
	cfg.F2B.JailDir = f2bDir

	opt := Options{
		StateDir: dir,
		Audit:    lg,
		Actor:    "schedule",
		Now:      func() time.Time { return now },
		DryRun: func(string, string) (f2b.DryRunResult, error) {
			return f2b.DryRunResult{Matched: 3, Missed: 1}, nil
		},
	}

	promoteExpired(cfg, opt, now, lg)

	got, err := LoadRecord(dir, rec.ID)
	if err != nil {
		t.Fatalf("加载记录失败: %v", err)
	}
	if got.Status != StatusLive {
		t.Fatalf("影子期到期后状态应为 live，实际 %s", got.Status)
	}
	if got.LiveAt == nil {
		t.Fatal("LiveAt 不应为空")
	}
	if !got.LiveAt.Equal(now) {
		t.Fatalf("LiveAt 应为 %s，实际 %s", now, got.LiveAt)
	}
}

// TestPromoteExpiredSkipsNotYetDue 验证 promoteExpired 不会 premature 地 promote 尚未到期的记录。
func TestPromoteExpiredSkipsNotYetDue(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	f2bDir := t.TempDir()
	stubFail2banClient(t)

	dryLog := filepath.Join(dir, "dryrun.log")
	if err := os.WriteFile(dryLog, []byte("log line\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// ShadowUntil 在将来，不应被 promote。
	shadowUntil := now.Add(30 * time.Minute)
	rec := Record{
		ID:          NewID(now),
		CreatedAt:   now,
		UpdatedAt:   now,
		Actor:       "test",
		Status:      StatusShadow,
		Draft:       validDraft(),
		FilterText:  "[Definition]\nfailregex = ^<HOST> - -",
		DryRunLog:   dryLog,
		ShadowUntil: &shadowUntil,
	}
	if err := SaveRecord(dir, rec); err != nil {
		t.Fatalf("保存 shadow 草案失败: %v", err)
	}

	lg, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.F2B.FilterDir = f2bDir
	cfg.F2B.JailDir = f2bDir

	opt := Options{
		StateDir: dir,
		Audit:    lg,
		Actor:    "schedule",
		Now:      func() time.Time { return now },
		DryRun: func(string, string) (f2b.DryRunResult, error) {
			return f2b.DryRunResult{Matched: 3, Missed: 1}, nil
		},
	}

	promoteExpired(cfg, opt, now, lg)

	got, err := LoadRecord(dir, rec.ID)
	if err != nil {
		t.Fatalf("加载记录失败: %v", err)
	}
	if got.Status != StatusShadow {
		t.Fatalf("影子期未到期时状态应保持 shadow，实际 %s", got.Status)
	}
	if got.LiveAt != nil {
		t.Fatalf("影子期未到期时 LiveAt 应为空，实际 %v", got.LiveAt)
	}
}

