package f2b

import (
	"os"
	"os/exec"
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
		// 蜜罐零误报、日志天生为空，默认就开着；另外两条要先 dryrun + 影子期，默认关。
		wantEnabled := n == "nginx-secops-trap"
		if p.Enabled != wantEnabled {
			t.Errorf("%s 的默认 enabled=%v，应为 %v", n, p.Enabled, wantEnabled)
		}
	}
}

// TestTrapJailRendersEnabled 保证"模板默认开启"与"渲染出来的 jail 一致"：
// 只看模板不看渲染，会出现"界面显示启用、文件里却是 false"。
func TestTrapJailRendersEnabled(t *testing.T) {
	p := Templates()["nginx-secops-trap"]
	text, err := Render(p, "2026-12-16T00:00:00Z")
	if err != nil {
		t.Fatalf("渲染失败: %v", err)
	}
	for _, want := range []string{"enabled  = true", "maxretry = 1", "bantime  = 2592000",
		"logpath  = /var/log/nginx/secops-trap.log", "backend  = polling"} {
		if !strings.Contains(text, want) {
			t.Errorf("渲染结果缺少 %q:\n%s", want, text)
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
		// A2：/.git/ 不能只认 config，HEAD/index/logs 才是扫描器最常探的
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:06 +0800] "GET /.git/HEAD HTTP/1.1" 404 153 "-" "Mozilla/5.0" rt=0.001 urt=-`, true},
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:07 +0800] "GET /.git/index HTTP/1.1" 404 153 "-" "Mozilla/5.0" rt=0.001 urt=-`, true},
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:08 +0800] "GET /.git/logs/HEAD HTTP/1.1" 404 153 "-" "Mozilla/5.0" rt=0.001 urt=-`, true},
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:09 +0800] "GET /.git/config HTTP/1.1" 403 153 "-" "Mozilla/5.0" rt=0.001 urt=-`, true},
		// A1：备份/打包文件指纹（只认 4xx/5xx）
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:10 +0800] "GET /backup/db.sql HTTP/1.1" 404 153 "-" "Mozilla/5.0" rt=0.001 urt=-`, true},
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:11 +0800] "GET /wp-config.php.bak HTTP/1.1" 404 153 "-" "Mozilla/5.0" rt=0.001 urt=-`, true},
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:12 +0800] "GET /archive.tar.gz HTTP/1.1" 403 153 "-" "Mozilla/5.0" rt=0.001 urt=-`, true},
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:13 +0800] "GET /www.zip HTTP/1.1" 404 153 "-" "Mozilla/5.0" rt=0.001 urt=-`, true},
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:14 +0800] "GET /index.php.swp HTTP/1.1" 404 153 "-" "Mozilla/5.0" rt=0.001 urt=-`, true},
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:15 +0800] "GET /legacy.old HTTP/1.1" 404 153 "-" "Mozilla/5.0" rt=0.001 urt=-`, true},
		// 正常静态资源即使 404 也不该命中扩展名指纹
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:16 +0800] "GET /download/report.pdf HTTP/1.1" 404 153 "-" "Mozilla/5.0" rt=0.001 urt=-`, false},
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:17 +0800] "GET /download/data.zip HTTP/1.1" 200 512 "-" "Mozilla/5.0" rt=0.001 urt=-`, false},
		{"nginx-secops-scan",
			`203.0.113.9 - - [21/Nov/2026:10:00:18 +0800] "GET /.env.production HTTP/1.1" 200 512 "-" "Mozilla/5.0" rt=0.001 urt=-`, false},
		{"nginx-secops-trap",
			`203.0.113.9 - - [21/Nov/2026:10:00:03 +0800] "GET /secops-trap/ HTTP/1.1" 404 153 "-" "curl/8.5" rt=0.000 urt=-`, true},
		{"nginx-secops-badbot",
			`203.0.113.9 - - [21/Nov/2026:10:00:04 +0800] "GET / HTTP/1.1" 404 153 "-" "sqlmap/1.8#stable" rt=0.010 urt=-`, true},
		// A3：(?i) 后大小写变体也要命中
		{"nginx-secops-badbot",
			`203.0.113.9 - - [21/Nov/2026:10:00:19 +0800] "GET /scan HTTP/1.1" 404 153 "-" "Nuclei/v3.0" rt=0.010 urt=-`, true},
		// A3：通用客户端降级为只观测，不进封禁规则
		{"nginx-secops-badbot",
			`203.0.113.9 - - [21/Nov/2026:10:00:20 +0800] "GET /api HTTP/1.1" 404 153 "-" "python-requests/2.31" rt=0.010 urt=-`, false},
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

// TestDeployFiltersMatchBuiltin 保证 deploy/fail2ban/filter.d 与 Filters() 是同内容。
// 两份硬编码一旦漂移，装包铺的 filter 和管理台写下的 filter 行为就不一致，
// 而 dryrun 又是在装机那份上做的，等于白验。
func TestDeployFiltersMatchBuiltin(t *testing.T) {
	dir := filepath.Join("..", "..", "deploy", "fail2ban", "filter.d")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读不到 %s: %v", dir, err)
	}
	files := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".conf")
		files[name] = true
		want, ok := Filters()[name]
		if !ok {
			t.Errorf("deploy 里有 %s.conf，但 Filters() 没有同名定义", name)
			continue
		}
		got, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("读 %s 失败: %v", e.Name(), err)
		}
		if string(got) != want {
			t.Errorf("%s 与 Filters()[%q] 不一致（装机铺的与管理台写的必须是同一份）", e.Name(), name)
		}
	}
	for name := range Filters() {
		if !files[name] {
			t.Errorf("Filters() 有 %q，但 deploy/fail2ban/filter.d 没有对应 .conf", name)
		}
	}
}

var uaGroupRe = regexp.MustCompile(`"\(\?:([a-z0-9|.\-]+)\)\[\^"\]\*"`)

// TestBadbotFilterAlignsWithNginxMap 保证 fail2ban 规则与 nginx $secops_badbot map 名单一致：
// 名单只在一边改，会出现"nginx 标记了但从不封"或"nginx 没标记却封了"的错位。
func TestBadbotFilterAlignsWithNginxMap(t *testing.T) {
	fail := failregexOf(t, filtersText(t, "nginx-secops-badbot"))
	if !strings.HasPrefix(fail, "(?i)") {
		t.Errorf("badbot failregex 必须以 (?i) 开头，否则漏掉 Nuclei/Xray/WPScan 等大小写变体")
	}
	// 通用客户端只观测不封禁：监控探针常用它们。
	for _, tok := range []string{"python-requests", "go-http-client"} {
		if strings.Contains(strings.ToLower(fail), tok) {
			t.Errorf("badbot 不应封 %q（只进 nginx 观测 map，真封会先打掉自己的探针）", tok)
		}
	}

	conf, err := os.ReadFile(filepath.Join("..", "..", "deploy", "nginx", "secops-anti-scan.conf"))
	if err != nil {
		t.Fatalf("读不到 nginx 配置: %v", err)
	}
	mapTokens := uaTokensFromNginxMap(t, string(conf))
	if len(mapTokens) == 0 {
		t.Fatal("nginx 配置里没解析到 $secops_badbot 的 UA 名单")
	}

	m := uaGroupRe.FindStringSubmatch(fail)
	if m == nil {
		t.Fatalf("无法从 badbot failregex 里解析 UA 名单: %s", fail)
	}
	filterTokens := map[string]bool{}
	for _, tok := range strings.Split(m[1], "|") {
		filterTokens[strings.ToLower(tok)] = true
	}
	observationOnly := map[string]bool{"python-requests": true, "go-http-client": true}
	for _, tok := range mapTokens {
		lt := strings.ToLower(tok)
		if observationOnly[lt] {
			if filterTokens[lt] {
				t.Errorf("%q 是只观测型 UA，不应出现在封禁规则里", tok)
			}
			continue
		}
		if !filterTokens[lt] {
			t.Errorf("nginx map 里有 UA %q，但 fail2ban 规则里没有（名单不一致）", tok)
		}
	}
	for lt := range filterTokens {
		found := false
		for _, tok := range mapTokens {
			if strings.ToLower(tok) == lt {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("fail2ban 规则里有 UA %q，但 nginx map 没标记（名单不一致）", lt)
		}
	}
}

func uaTokensFromNginxMap(t *testing.T, conf string) []string {
	t.Helper()
	re := regexp.MustCompile(`"~\*\(([^)]*)\)"`)
	m := re.FindStringSubmatch(conf)
	if m == nil {
		return nil
	}
	var toks []string
	for _, tok := range strings.Split(m[1], "|") {
		if tok = strings.TrimSpace(tok); tok != "" {
			toks = append(toks, tok)
		}
	}
	return toks
}

// TestIgnoreIPDefaultAndValidation：ignoreip 直接进 jail 配置，必须默认安全且拒绝注入。
func TestIgnoreIPDefaultAndValidation(t *testing.T) {
	p := Templates()["nginx-secops-scan"]
	if p.IgnoreIP == "" {
		t.Fatal("普通模板应预填默认 ignoreip（本机 + 私网）")
	}
	out, err := Render(p, "2026-12-14T00:00:00Z")
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	if !strings.Contains(out, "ignoreip = "+DefaultIgnoreIP) {
		t.Errorf("jail 未渲染默认 ignoreip:\n%s", out)
	}
	if !strings.Contains(DefaultIgnoreIP, "127.0.0.1/8") || !strings.Contains(DefaultIgnoreIP, "::1") {
		t.Errorf("默认 ignoreip 必须含回环: %q", DefaultIgnoreIP)
	}

	// 空值也要落默认，否则等于沿用 fail2ban 的 127.0.0.1/8，内网探针会被封
	p.IgnoreIP = ""
	out, err = Render(p, "2026-12-14T00:00:00Z")
	if err != nil {
		t.Fatalf("空 ignoreip 渲染失败: %v", err)
	}
	if !strings.Contains(out, "ignoreip = "+DefaultIgnoreIP) {
		t.Errorf("空 ignoreip 应回落到默认值:\n%s", out)
	}

	p.IgnoreIP = "203.0.113.7 2001:db8::/32"
	if err := p.Validate(); err != nil {
		t.Fatalf("合法 IP/CIDR 应通过: %v", err)
	}
	out, _ = Render(p, "2026-12-14T00:00:00Z")
	if !strings.Contains(out, "ignoreip = 203.0.113.7 2001:db8::/32") {
		t.Errorf("自定义 ignoreip 未按原样渲染:\n%s", out)
	}

	for _, bad := range []string{"1.2.3.4; rm -rf /", "10.0.0.0/33", "not-an-ip", "1.2.3.4\n[sshd]"} {
		p.IgnoreIP = bad
		if err := p.Validate(); err == nil {
			t.Errorf("非法 ignoreip %q 应被拒", bad)
		}
	}
}

// TestBadbotRequiresExplicitIgnoreIP：按 UA 封禁的规则必须由使用者显式确认放行清单。
func TestBadbotRequiresExplicitIgnoreIP(t *testing.T) {
	p := Templates()["nginx-secops-badbot"]
	if p.IgnoreIP != "" {
		t.Errorf("badbot 模板不应预填 ignoreip（否则“显式确认”形同虚设）: %q", p.IgnoreIP)
	}
	p.Enabled = true
	if err := p.Validate(); err == nil {
		t.Fatal("badbot 启用且 ignoreip 为空时必须被拒")
	}
	p.IgnoreIP = DefaultIgnoreIP
	if err := p.Validate(); err != nil {
		t.Fatalf("显式填了 ignoreip 应允许启用: %v", err)
	}
	p.Enabled = false
	p.IgnoreIP = ""
	if err := p.Validate(); err != nil {
		t.Errorf("未启用时不应要求 ignoreip: %v", err)
	}
}

// TestBackendRender：Debian 把全局 backend 设成 systemd 时 logpath 不生效，
// 因此文件日志的 jail 必须默认显式 backend=polling；非法取值必须拒绝。
func TestBackendRender(t *testing.T) {
	p := Templates()["nginx-secops-scan"]
	p.Backend = ""
	out, err := Render(p, "2026-12-14T00:00:00Z")
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	if !strings.Contains(out, "backend  = polling") {
		t.Errorf("未设置 Backend 时应默认 polling（否则 logpath 被 systemd backend 忽略）：\n%s", out)
	}

	p.Backend = "pyinotify"
	out, err = Render(p, "2026-12-14T00:00:00Z")
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	if !strings.Contains(out, "backend  = pyinotify") {
		t.Errorf("未渲染显式 backend = pyinotify:\n%s", out)
	}

	for _, bad := range []string{"systemd\n[sshd]", "polling; rm -rf /", "Polling"} {
		p.Backend = bad
		if err := p.Validate(); err == nil {
			t.Errorf("非法 backend %q 应被拒", bad)
		}
	}
}

func TestDetectRealIP(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	full := "http {\n    set_real_ip_from 10.0.0.0/8;\n    real_ip_header X-Forwarded-For;\n}\n"
	if err := os.WriteFile(conf, []byte(full), 0o644); err != nil {
		t.Fatal(err)
	}
	info := DetectRealIP(dir)
	if !info.Checked || !info.Configured || !info.SetRealIP || !info.RealIPHead {
		t.Fatalf("完整配置应被识别: %+v", info)
	}
	if len(info.Files) != 1 {
		t.Errorf("应记下命中的配置文件: %+v", info.Files)
	}

	if err := os.WriteFile(conf, []byte("    set_real_ip_from 10.0.0.0/8;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	info = DetectRealIP(dir)
	if !info.Checked || info.Configured || !info.SetRealIP || info.RealIPHead {
		t.Fatalf("只配 set_real_ip_from 时 Configured 必须为 false: %+v", info)
	}

	empty := t.TempDir()
	info = DetectRealIP(empty)
	if info.Checked || info.Configured {
		t.Errorf("空目录不应判定为已配置: %+v", info)
	}
}

// B11：所有模板显式 nftables，避免同一台机器上规则分散在 nft 与 iptables 两处。
func TestAllTemplatesUseNftablesBanAction(t *testing.T) {
	for name, p := range Templates() {
		if p.Action != "nftables-multiport" {
			t.Errorf("%s 的 banaction=%q，应显式指定 nftables-multiport", name, p.Action)
		}
	}
}

// TestUpstreamModeTemplates：sshd-ddos / postfix-sasl 必须走上游 0.10+ 的 filter+mode。
//
// 真机（Ubuntu 24.04 / fail2ban 1.0.2）既没有 filter.d/sshd-ddos.conf 也没有
// filter.d/postfix-sasl.conf；继续引用旧名会得到
// `ERROR: No failure-id group in ...`（fail2ban-regex 把不存在的 filter 名当正则）。
func TestUpstreamModeTemplates(t *testing.T) {
	ddos := Templates()["sshd-ddos"]
	if ddos.Filter != "sshd" || ddos.Mode != "ddos" {
		t.Errorf("sshd-ddos 应为 filter=sshd + mode=ddos，实际 filter=%q mode=%q", ddos.Filter, ddos.Mode)
	}
	out, err := Render(ddos, "2026-12-16T00:00:00Z")
	if err != nil {
		t.Fatalf("渲染失败: %v", err)
	}
	if !strings.Contains(out, "mode     = ddos") {
		t.Errorf("jail 未渲染 mode=ddos：\n%s", out)
	}

	sasl := Templates()["postfix-sasl"]
	if sasl.Filter != "postfix" || sasl.Mode != "auth" {
		t.Errorf("postfix-sasl 应为 filter=postfix + mode=auth，实际 filter=%q mode=%q", sasl.Filter, sasl.Mode)
	}

	for _, bad := range []string{"ddos extra", "DDoS", "ddos; reboot", "[sshd]"} {
		p := ddos
		p.Mode = bad
		if err := p.Validate(); err == nil {
			t.Errorf("非法 mode %q 应被拒", bad)
		}
	}
}

// TestLogPathMustBeAbsolute：日志路径可配置到任意目录，但必须是规范化绝对路径。
func TestLogPathMustBeAbsolute(t *testing.T) {
	p := Templates()["sshd"]
	for _, bad := range []string{"", "var/log/auth.log", "/var/log/../etc/shadow", "/var/log/a\n[sshd]"} {
		p.LogPath = bad
		if err := p.Validate(); err == nil {
			t.Errorf("非法 logpath %q 应被拒", bad)
		}
	}
	for _, ok := range []string{"/var/log/auth.log", "/opt/app/logs/auth.log"} {
		p.LogPath = ok
		if err := p.Validate(); err != nil {
			t.Errorf("合法 logpath %q 应通过: %v", ok, err)
		}
	}
}

func TestMaskIP(t *testing.T) {
	cases := map[string]string{
		"203.0.113.9":        "203.0.113.x",
		"2001:db8::1":        "2001:db8:****",
		"2001:db8:1:2:3:4::": "2001:db8:****",
		"not-an-ip":          "***",
	}
	for in, want := range cases {
		if got := MaskIP(in); got != want {
			t.Errorf("MaskIP(%q)=%q，期望 %q", in, got, want)
		}
	}
}

// B10：解封参数先校验，非法值不能进 fail2ban-client 命令行。
func TestUnbanRejectsInvalidInput(t *testing.T) {
	if _, err := Unban("sshd]; rm -rf /", "203.0.113.9"); err == nil {
		t.Error("非法 jail 名应被拒")
	}
	if _, err := Unban("sshd", "203.0.113.9; reboot"); err == nil {
		t.Error("非法 IP 应被拒")
	}
}

// B12：解析 fail2ban.log 的封禁命中，IP 必须脱敏。
func TestRecentBansParseAndMask(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fail2ban.log")
	// 前缀空格按真实 fail2ban 日志补齐，防止正则又写死成单空格。
	content := `2026-12-14 10:00:00,123 fail2ban.actions        [1]: NOTICE  [sshd] Ban 203.0.113.9
2026-12-14 10:00:01,123 fail2ban.actions        [1]: NOTICE  [sshd] Restore Ban 203.0.113.10
2026-12-14 10:00:02,123 fail2ban.actions        [1]: NOTICE  [sshd] Unban 203.0.113.9
随机噪声行
2026-12-14 10:00:03,123 fail2ban.actions        [1]: NOTICE  [nginx-secops-trap] Ban 2001:db8::1
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	bans, err := RecentBans(path, 10)
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(bans) != 3 {
		t.Fatalf("应解析出 3 条命中（Unban 与噪声行不算），实际 %d: %+v", len(bans), bans)
	}
	if bans[0].Jail != "sshd" || bans[0].IP != "203.0.113.x" {
		t.Errorf("首条解析错误: %+v", bans[0])
	}
	if bans[2].IP != "2001:db8:****" {
		t.Errorf("IPv6 脱敏错误: %+v", bans[2])
	}
	if strings.Contains(bans[0].IP, "203.0.113.9") {
		t.Errorf("原始 IP 未脱敏: %+v", bans[0])
	}

	tail, err := RecentBans(path, 2)
	if err != nil || len(tail) != 2 || tail[1].Jail != "nginx-secops-trap" {
		t.Errorf("limit 生效错误: %+v, %v", tail, err)
	}
}

func TestTailBytesDropsPartialFirstLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	if err := os.WriteFile(path, []byte("aaaa\nbbbb\ncccc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := tailBytes(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "cccc\n" {
		t.Errorf("tailBytes 应丢掉被截断的首行，得到 %q", string(b))
	}
	b, err = tailBytes(path, 1024)
	if err != nil || string(b) != "aaaa\nbbbb\ncccc\n" {
		t.Errorf("小文件应整份返回: %q, %v", string(b), err)
	}
}

// DryRunTail 需要 fail2ban-regex；本机没装时跳过（CI/dev-122 上会真跑）。
func TestDryRunTailIfAvailable(t *testing.T) {
	if _, err := exec.LookPath("fail2ban-regex"); err != nil {
		t.Skip("本机没有 fail2ban-regex")
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	line := `203.0.113.9 - - [14/Dec/2026:10:00:00 +0800] "GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0" rt=0.001 urt=-` + "\n"
	if err := os.WriteFile(logPath, []byte(line+line), 0o644); err != nil {
		t.Fatal(err)
	}
	filter := filepath.Join(dir, "f.conf")
	if err := os.WriteFile(filter, []byte(Filters()["nginx-secops-scan"]), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := DryRunTail(logPath, filter, 0)
	if err != nil {
		t.Fatalf("DryRunTail 失败: %v", err)
	}
	if res.Matched != 2 {
		t.Errorf("应命中 2 条，实际 %d", res.Matched)
	}
}
