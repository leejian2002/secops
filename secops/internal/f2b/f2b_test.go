package f2b

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// TestApplyWritesCustomFilterText 保证 AI 生成的 filter 与 jail 一起落盘，
// 而不是走"发行版自带 filter 只提示"的分支。
func TestApplyWritesCustomFilterText(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("需要 shell 脚本桩 fail2ban-client")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "fail2ban-client"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	filterDir := filepath.Join(dir, "filter.d")
	jailDir := filepath.Join(dir, "jail.d")
	p := Params{Name: "secops-ai-test", Filter: "secops-ai-test",
		LogPath: "/var/log/nginx/access.log", MaxRetry: 5, FindTime: 600, BanTime: 3600,
		Action: "dummy", Enabled: true}
	custom := "# custom\n[Definition]\nfailregex = ^<HOST> - GET /wp-login\\.php 404\n"
	res, err := Apply(p, ApplyOptions{FilterDir: filterDir, JailDir: jailDir, FilterText: custom})
	if err != nil {
		t.Fatalf("Apply 失败: %v", err)
	}
	if !res.Wrote || !res.Tested {
		t.Fatalf("应写入并通过 -t 校验: %+v", res)
	}
	got, err := os.ReadFile(res.FilterPath)
	if err != nil || string(got) != custom {
		t.Fatalf("自定义 filter 未按原样写入: %v\n%s", err, got)
	}
	jail, _ := os.ReadFile(res.JailPath)
	if !strings.Contains(string(jail), "banaction = dummy") {
		t.Fatalf("jail 未写入 banaction:\n%s", jail)
	}
}

func TestAllTemplatesRender(t *testing.T) {
	for name, p := range Templates() {
		if p.Name != name {
			t.Errorf("模板键 %q 与 Name %q 不一致（会导致 jail 名与文件名错位）", name, p.Name)
		}
		if err := p.Validate(); err != nil {
			t.Errorf("模板 %s 参数非法: %v", name, err)
			continue
		}
		out, err := Render(p, "2026-11-21T00:00:00Z")
		if err != nil {
			t.Errorf("模板 %s 渲染失败: %v", name, err)
			continue
		}
		for _, want := range []string{"[" + p.Name + "]", "filter   = " + p.Filter, "logpath  = " + p.LogPath} {
			if !strings.Contains(out, want) {
				t.Errorf("模板 %s 缺少 %q\n%s", name, want, out)
			}
		}
		if p.Action != "" && !strings.Contains(out, "banaction = "+p.Action) {
			t.Errorf("模板 %s 声明了 action 但未渲染 banaction", name)
		}
	}
}

func TestTemplatesHaveDescriptions(t *testing.T) {
	// 管理台要显示"这个 filter 到底防什么"，所以每个模板都必须有一句
	// 具体到"看哪份日志、命中什么行为"的说明，而不是空话。
	if len(Templates()) != 11 {
		t.Fatalf("模板数应为 11，实际 %d", len(Templates()))
	}
	for name, p := range Templates() {
		desc := strings.TrimSpace(p.Desc)
		if len([]rune(desc)) < 20 {
			t.Errorf("%s 的说明太短（%d 字）：%q", name, len([]rune(desc)), desc)
			continue
		}
		if base := filepath.Base(p.LogPath); !strings.Contains(desc, base) {
			t.Errorf("%s 的说明没点出日志文件 %s：%q", name, base, desc)
		}
		for _, empty := range []string{"安全防护", "保护服务器", "提高安全性"} {
			if strings.Contains(desc, empty) {
				t.Errorf("%s 的说明是空话 %q：%q", name, empty, desc)
			}
		}
	}
}

func TestScanTemplatesUseBanAction(t *testing.T) {
	// 三条漏扫/爬虫规则必须显式指定 nftables，避免与 secops 的 inet secops 表混淆成 iptables
	for _, n := range []string{"nginx-secops-scan", "nginx-secops-trap", "nginx-secops-badbot"} {
		p, ok := Templates()[n]
		if !ok {
			t.Fatalf("缺少模板 %s", n)
		}
		if p.Action != "nftables-multiport" {
			t.Errorf("%s 的 banaction=%q，应为 nftables-multiport", n, p.Action)
		}
		if !p.Enabled {
			// 默认关闭是刻意的：这三条要先 dryrun + 影子期，不能装完就封
			if p.Enabled {
				t.Errorf("%s 不应默认启用", n)
			}
		}
	}
}

func TestTrapAllowsSingleHit(t *testing.T) {
	p := Templates()["nginx-secops-trap"]
	if p.MaxRetry != 1 {
		t.Fatalf("蜜罐规则 maxretry 应为 1，实际 %d", p.MaxRetry)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("maxretry=1 必须被校验接受: %v", err)
	}
}

func TestValidateBounds(t *testing.T) {
	base := Params{Name: "x", Filter: "sshd", LogPath: "/var/log/auth.log",
		MaxRetry: 5, FindTime: 600, BanTime: 3600}
	cases := []struct {
		name  string
		mut   func(*Params)
		valid bool
	}{
		{"合法基线", func(p *Params) {}, true},
		{"maxretry=0", func(p *Params) { p.MaxRetry = 0 }, false},
		{"maxretry=101", func(p *Params) { p.MaxRetry = 101 }, false},
		{"findtime=5", func(p *Params) { p.FindTime = 5 }, false},
		{"findtime=86401", func(p *Params) { p.FindTime = 86401 }, false},
		{"bantime=30", func(p *Params) { p.BanTime = 30 }, false},
		{"bantime 一年", func(p *Params) { p.BanTime = 31536000 }, true},
		{"空 filter", func(p *Params) { p.Filter = "" }, false},
		{"空 logpath", func(p *Params) { p.LogPath = "" }, false},
		{"大写 jail 名", func(p *Params) { p.Name = "SSHD" }, false},
		{"注入型 jail 名", func(p *Params) { p.Name = "a]b" }, false},
	}
	for _, c := range cases {
		p := base
		c.mut(&p)
		err := p.Validate()
		if c.valid && err != nil {
			t.Errorf("%s 应通过却被拒: %v", c.name, err)
		}
		if !c.valid && err == nil {
			t.Errorf("%s 应被拒却通过", c.name)
		}
	}
}

// 自建 filter 必须真的能匹配我们推荐的 log_format。
func TestCustomFiltersCoverCustomTemplates(t *testing.T) {
	filters := Filters()
	if len(filters) != 3 {
		t.Fatalf("自建 filter 数量=%d，应为 3", len(filters))
	}
	tmpl := Templates()
	for name, text := range filters {
		if _, ok := tmpl[name]; !ok {
			t.Errorf("filter %s 没有对应的 jail 模板", name)
		}
		if !strings.Contains(text, "[Definition]") || !strings.Contains(text, "failregex = ") {
			t.Errorf("filter %s 结构不完整", name)
		}
		if !strings.Contains(text, "<HOST>") {
			t.Errorf("filter %s 的 failregex 没有 <HOST>（fail2ban 无法确定封禁对象）", name)
		}
		if !strings.Contains(text, "datepattern = ") {
			t.Errorf("filter %s 缺少 datepattern（findtime 窗口会算错）", name)
		}
	}
}

func TestFiltersMatchSampleLogs(t *testing.T) {
	cases := []struct {
		filter  string
		line    string
		matches bool
	}{
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:00 +0800] "GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0" rt=0.001 urt=-`, true},
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:01 +0800] "GET /actuator/env HTTP/1.1" 403 153 "-" "curl/8.5" rt=0.002 urt=-`, true},
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:02 +0800] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0" rt=0.010 urt=0.008`, false},
		{"nginx-secops-trap",
			`203.0.113.9 - - [21/Nov/2026:10:00:03 +0800] "GET /secops-trap/ HTTP/1.1" 404 153 "-" "curl/8.5" rt=0.000 urt=-`, true},
		{"nginx-secops-badbot",
			`203.0.113.9 - - [21/Nov/2026:10:00:04 +0800] "GET / HTTP/1.1" 404 153 "-" "sqlmap/1.8#stable" rt=0.010 urt=-`, true},
		{"nginx-secops-badbot",
			`203.0.113.9 - - [21/Nov/2026:10:00:05 +0800] "GET /healthz HTTP/1.1" 404 153 "-" "Go-http-client/1.1" rt=0.001 urt=-`, false},
	}
	for _, c := range cases {
		text := filtersText(t, c.filter)
		re := regexp.MustCompile("(?m)" + failregexOf(t, text))
		// fail2ban 的判定是 failregex 命中且 ignoreregex 不命中，两者都要测
		fail := re.MatchString(c.line)
		ignore := false
		if pat := ignoreregexOf(text); pat != "" {
			ignore = regexp.MustCompile("(?m)" + pat).MatchString(c.line)
		}
		got := fail && !ignore
		if got != c.matches {
			t.Errorf("%s 对样本行匹配=%v，期望 %v\n  行: %s\n  规则: %s", c.filter, got, c.matches, c.line, re.String())
		}
	}
}

func filtersText(t *testing.T, name string) string {
	t.Helper()
	text, ok := Filters()[name]
	if !ok {
		t.Fatalf("缺少 filter %s", name)
	}
	return text
}

func ignoreregexOf(filterText string) string {
	for _, line := range strings.Split(filterText, "\n") {
		if strings.HasPrefix(line, "ignoreregex = ") {
			re := strings.TrimSpace(strings.TrimPrefix(line, "ignoreregex = "))
			if re == "" {
				return ""
			}
			return strings.ReplaceAll(re, "<HOST>", "(?:[0-9]{1,3}(?:\\.[0-9]{1,3}){3})")
		}
	}
	return ""
}

// failregexOf 把 fail2ban 正则转成 Go regexp：<HOST> → 具体的 IP 捕获组，去掉 datepattern。
func failregexOf(t *testing.T, filterText string) string {
	t.Helper()
	for _, line := range strings.Split(filterText, "\n") {
		if strings.HasPrefix(line, "failregex = ") {
			re := strings.TrimPrefix(line, "failregex = ")
			re = strings.ReplaceAll(re, "<HOST>", "(?:[0-9]{1,3}(?:\\.[0-9]{1,3}){3})")
			return re
		}
	}
	t.Fatalf("filter 中没有 failregex 行")
	return ""
}
