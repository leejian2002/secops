package nginxlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTree 造一棵 nginx 配置树，返回主配置路径。
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("建目录 %s 失败: %v", name, err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatalf("写 %s 失败: %v", name, err)
		}
	}
	return filepath.Join(dir, "nginx.conf")
}

func mustPlan(t *testing.T, confPath string) ([]fileChange, planInfo, *layout) {
	t.Helper()
	l, err := analyzeLayout(confPath, DefaultLogPath)
	if err != nil {
		t.Fatalf("解析配置失败: %v", err)
	}
	changes, info, err := planChanges(l, Options{FormatName: DefaultFormatName})
	if err != nil {
		t.Fatalf("算计划失败: %v", err)
	}
	return changes, info, l
}

func findChange(changes []fileChange, base string) *fileChange {
	for i := range changes {
		if filepath.Base(changes[i].Path) == base {
			return &changes[i]
		}
	}
	return nil
}

// TestPlanAddsHTTPAndServerLog 覆盖最常见布局：http 层已有 access_log，
// 站点里有的 server 自己写了 access_log、有的靠继承。
func TestPlanAddsHTTPAndServerLog(t *testing.T) {
	confPath := writeTree(t, map[string]string{
		"nginx.conf": `events {}
http {
    access_log /var/log/nginx/access.log;
    include conf.d/*.conf;
    include sites-enabled/*;
}
`,
		"conf.d/.keep": "",
		"sites-enabled/site.conf": `server {
    listen 80;
    access_log /var/log/nginx/access.log;
    location / { return 200; }
}

server {
    listen 8080;
    location / { return 200; }
}
`,
	})
	if err := os.MkdirAll(filepath.Join(filepath.Dir(confPath), "conf.d"), 0o755); err != nil {
		t.Fatal(err)
	}

	changes, info, _ := mustPlan(t, confPath)
	if info.ConfFileAction != "created" {
		t.Fatalf("应新建 http 片段，实际 %q（%+v）", info.ConfFileAction, info)
	}
	conf := findChange(changes, confFileName)
	if conf == nil {
		t.Fatalf("缺少 http 片段改动: %+v", changes)
	}
	body := string(conf.New)
	if !strings.Contains(body, "log_format secops") || !strings.Contains(body, "access_log "+DefaultLogPath+" secops;") {
		t.Fatalf("http 片段内容不对:\n%s", body)
	}

	site := findChange(changes, "site.conf")
	if site == nil {
		t.Fatalf("站点文件应追加 access_log: %+v", changes)
	}
	// 只追加一次，且在原有 access_log 后面：第二个 server 没写 access_log，不能碰。
	if n := strings.Count(string(site.New), DefaultLogPath); n != 1 {
		t.Fatalf("应只追加 1 行 access_log，实际 %d:\n%s", n, site.New)
	}
	if !strings.Contains(string(site.New), "access_log /var/log/nginx/access.log;\n    access_log "+DefaultLogPath+" secops;") {
		t.Fatalf("新行应紧跟原有 access_log:\n%s", site.New)
	}
	// 原有 access_log + 我们新增的那行 + 两个 server 的蜜罐 location 各一行 = 4
	if strings.Count(string(site.New), "access_log") != 4 {
		t.Fatalf("原有 access_log 不能被删/改:\n%s", site.New)
	}
	// 蜜罐 location 属 server 上下文：两个 server 都要有（第二个只继承 http 层日志）
	if !strings.Contains(string(site.New), "location ~ "+TrapLocationPattern+" {") ||
		!strings.Contains(string(site.New), "access_log "+DefaultTrapLogPath+" secops;") ||
		!strings.Contains(string(site.New), "return 404;") {
		t.Fatalf("应注入蜜罐 location:\n%s", site.New)
	}
	if strings.Count(string(site.New), "location ~ "+TrapLocationPattern) != 2 {
		t.Fatalf("每个 server 应各注入一个蜜罐 location（只继承日志的 server 也要）:\n%s", site.New)
	}
	// 第二个 server 没写自己的 access_log：不能给它加 secops 访问日志（会盖掉继承），
	// 但蜜罐 location 例外（location 属 server 上下文）。
	if n := strings.Count(string(site.New), "access_log "+DefaultLogPath); n != 1 {
		t.Fatalf("secops 访问日志只应加一次，实际 %d:\n%s", n, site.New)
	}
	// 只继承日志的 server：蜜罐 location 自成一行，原有语句缩进不变
	if !strings.Contains(string(site.New), "server {\n    location ~ "+TrapLocationPattern+" {") {
		t.Fatalf("蜜罐 location 应作为 server 的第一条语句且不改原语句缩进:\n%s", site.New)
	}
	if !strings.Contains(string(site.New), "\n    listen 8080;") {
		t.Fatalf("原有 listen 的缩进不能被打乱:\n%s", site.New)
	}
}

// TestPlanIdempotent 保证重复执行不重复追加。
func TestPlanIdempotent(t *testing.T) {
	confPath := writeTree(t, map[string]string{
		"nginx.conf": `events {}
http {
    access_log /var/log/nginx/access.log;
    include conf.d/*.conf;
    include sites-enabled/*;
}
`,
		"sites-enabled/site.conf": `server {
    listen 80;
    access_log /var/log/nginx/access.log;
}
`,
	})
	if err := os.MkdirAll(filepath.Join(filepath.Dir(confPath), "conf.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	changes, _, _ := mustPlan(t, confPath)
	if len(changes) == 0 {
		t.Fatal("首轮应有改动")
	}
	for _, c := range changes {
		if c.Delete {
			continue
		}
		if err := os.WriteFile(c.Path, c.New, 0o644); err != nil {
			t.Fatalf("模拟落盘失败: %v", err)
		}
	}

	again, info, _ := mustPlan(t, confPath)
	if len(again) != 0 {
		t.Fatalf("重复执行不应再有改动，实际 %+v", again)
	}
	if info.ConfFileAction != "none" {
		t.Fatalf("重复执行片段动作应为 none，实际 %q", info.ConfFileAction)
	}
}

// TestPlanReusesEquivalentFormat 覆盖"已有等价 log_format secops"（单引号、跨行）：
// 不重复定义，只补 access_log。
func TestPlanReusesEquivalentFormat(t *testing.T) {
	confPath := writeTree(t, map[string]string{
		"nginx.conf": `events {}
http {
    include conf.d/*.conf;
    access_log /var/log/nginx/access.log;
}
`,
		"conf.d/format.conf": `log_format secops '$remote_addr - $remote_user [$time_local] "$request" '
                       '$status $body_bytes_sent "$http_referer" "$http_user_agent" '
                       'rt=$request_time urt=$upstream_response_time';
`,
	})
	changes, info, _ := mustPlan(t, confPath)
	if !info.FormatExisting {
		t.Fatal("应识别到已有 log_format secops")
	}
	if info.FormatWarning != "" {
		t.Fatalf("等价定义不应告警: %s", info.FormatWarning)
	}
	conf := findChange(changes, confFileName)
	if conf == nil {
		t.Fatalf("应补 access_log: %+v", changes)
	}
	if strings.Contains(string(conf.New), "\nlog_format") {
		t.Fatalf("已有等价定义时不能重复定义:\n%s", conf.New)
	}
}

// TestPlanWarnsOnDifferentFormat 覆盖同名但字段不同的 log_format：
// 不报重复定义，但要明确告诉用户规则可能取不到字段。
func TestPlanWarnsOnDifferentFormat(t *testing.T) {
	confPath := writeTree(t, map[string]string{
		"nginx.conf": `events {}
http {
    include conf.d/*.conf;
    access_log /var/log/nginx/access.log;
}
`,
		"conf.d/format.conf": `log_format secops '$remote_addr "$request" $status';
`,
	})
	changes, info, _ := mustPlan(t, confPath)
	if !info.FormatExisting || info.FormatWarning == "" {
		t.Fatalf("同名不同字段应告警: %+v", info)
	}
	conf := findChange(changes, confFileName)
	if conf == nil || strings.Contains(string(conf.New), "\nlog_format") {
		t.Fatalf("不能重复定义 log_format: %+v", changes)
	}
}

// TestPlanSkipsAccessLogOff 覆盖 access_log off：不改变用户的日志策略。
func TestPlanSkipsAccessLogOff(t *testing.T) {
	confPath := writeTree(t, map[string]string{
		"nginx.conf": `events {}
http {
    access_log off;
    include conf.d/*.conf;
    include sites-enabled/*;
}
`,
		"conf.d/format.conf": `log_format secops '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" rt=$request_time urt=$upstream_response_time';
`,
		"sites-enabled/site.conf": `server {
    listen 80;
    access_log off;
}
`,
	})
	changes, info, _ := mustPlan(t, confPath)
	if len(changes) != 0 {
		t.Fatalf("access_log off 时不应改动: %+v", changes)
	}
	joined := strings.Join(info.Warnings, "|")
	if !strings.Contains(joined, "off") {
		t.Fatalf("应说明为什么跳过: %v", info.Warnings)
	}
}

// TestPlanServerOnlyOverride 覆盖 http 层没有写 access_log、但 server 自己写了：
// 只在 server 里追加，绝不把 http 层的默认日志顶掉。
func TestPlanServerOnlyOverride(t *testing.T) {
	confPath := writeTree(t, map[string]string{
		"nginx.conf": `events {}
http {
    include conf.d/*.conf;
    include sites-enabled/*;
}
`,
		"conf.d/format.conf": `log_format secops '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" rt=$request_time urt=$upstream_response_time';
`,
		"sites-enabled/site.conf": `server {
    listen 80;
    access_log /var/log/nginx/access.log;
}
`,
	})
	changes, info, _ := mustPlan(t, confPath)
	if len(changes) != 1 {
		t.Fatalf("只应有 1 个改动（站点文件），实际 %+v", changes)
	}
	site := findChange(changes, "site.conf")
	if site == nil {
		t.Fatalf("缺少站点改动: %+v", changes)
	}
	for _, w := range info.Warnings {
		if strings.Contains(w, "log_format") {
			t.Fatalf("已有等价的 log_format 不应告警: %s", w)
		}
	}
}

// TestPlanTrapLocationIdempotent 覆盖蜜罐 location 的注入与幂等：
// 首轮注入一次，重复执行不再追加；用户已有等价 location 时直接复用。
func TestPlanTrapLocationIdempotent(t *testing.T) {
	confPath := writeTree(t, map[string]string{
		"nginx.conf": `events {}
http {
    include conf.d/*.conf;
    include sites-enabled/*;
}
`,
		"conf.d/format.conf": `log_format secops '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" rt=$request_time urt=$upstream_response_time';
`,
		"sites-enabled/site.conf": `server {
    listen 80;
    access_log /var/log/nginx/access.log;
}
`,
	})
	changes, info, _ := mustPlan(t, confPath)
	if info.TrapAdded != 1 || info.TrapReused != 0 || info.TrapServers != 1 {
		t.Fatalf("首轮应注入 1 个蜜罐 location: %+v", info)
	}
	if len(info.TrapFiles) != 1 || filepath.Base(info.TrapFiles[0]) != "site.conf" {
		t.Fatalf("应记录注入到哪个文件: %v", info.TrapFiles)
	}
	for _, c := range changes {
		if c.Delete {
			continue
		}
		if err := os.WriteFile(c.Path, c.New, 0o644); err != nil {
			t.Fatalf("模拟落盘失败: %v", err)
		}
	}

	again, info2, _ := mustPlan(t, confPath)
	if len(again) != 0 {
		t.Fatalf("重复执行不应再有改动，实际 %+v", again)
	}
	if info2.TrapReused != 1 || info2.TrapAdded != 0 {
		t.Fatalf("第二轮应复用已有 location: %+v", info2)
	}
}

// TestPlanReusesUserTrapLocation 覆盖"用户自己写了等价蜜罐 location"：
// 不重复注入（重复 location 会让 nginx -t 直接报 duplicate location）。
func TestPlanReusesUserTrapLocation(t *testing.T) {
	confPath := writeTree(t, map[string]string{
		"nginx.conf": `events {}
http {
    include conf.d/*.conf;
    include sites-enabled/*;
}
`,
		"conf.d/format.conf": `log_format secops '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" rt=$request_time urt=$upstream_response_time';
`,
		"sites-enabled/site.conf": `server {
    listen 80;
    access_log /var/log/nginx/access.log;
    location = /secops-trap { return 404; }
}
`,
	})
	changes, info, _ := mustPlan(t, confPath)
	if info.TrapAdded != 0 || info.TrapReused != 1 {
		t.Fatalf("已有等价 location 应复用: %+v", info)
	}
	site := findChange(changes, "site.conf")
	if site != nil && strings.Contains(string(site.New), DefaultTrapLogPath) {
		t.Fatalf("不应重复注入蜜罐 location:\n%s", site.New)
	}
}

// TestPlanNoTrap 覆盖 --no-trap：只接访问日志，不动蜜罐。
func TestPlanNoTrap(t *testing.T) {
	confPath := writeTree(t, map[string]string{
		"nginx.conf": `events {}
http {
    include conf.d/*.conf;
    include sites-enabled/*;
}
`,
		"conf.d/format.conf": `log_format secops '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" rt=$request_time urt=$upstream_response_time';
`,
		"sites-enabled/site.conf": `server {
    listen 80;
    access_log /var/log/nginx/access.log;
}
`,
	})
	l, err := analyzeLayout(confPath, DefaultLogPath)
	if err != nil {
		t.Fatal(err)
	}
	_, info, err := planChanges(l, Options{FormatName: DefaultFormatName, NoTrap: true})
	if err != nil {
		t.Fatal(err)
	}
	if info.TrapServers != 0 || len(info.TrapFiles) != 0 {
		t.Fatalf("--no-trap 不应注入: %+v", info)
	}
}

// TestExpandIncludeSkipsDotfiles 覆盖"备份文件不能被当成配置再改一遍"：
// nginx 的 glob 不加载点文件，我们展开 include 时也要跳过。
func TestExpandIncludeSkipsDotfiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.conf"), []byte("server {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".secops-bak-1-a.conf"), []byte("server {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := expandInclude(filepath.Join(dir, "*.conf"), dir)
	if len(got) != 1 || filepath.Base(got[0]) != "a.conf" {
		t.Fatalf("点文件应被跳过，实际 %v", got)
	}
}

// TestParserHandlesCommentsAndQuotes 保证注释里的花括号、引号里的分号不会打乱解析。
func TestParserHandlesCommentsAndQuotes(t *testing.T) {
	src := `# server { 注释里的花括号
http {
    log_format secops 'a;b{c}';
    server {
        # access_log /var/log/nginx/off.log;
        access_log /var/log/nginx/access.log;
    }
}
`
	root := parseConf(src)
	var http *confNode
	for _, n := range root.Nodes {
		if n.Name == "http" {
			http = n
		}
	}
	if http == nil {
		t.Fatal("未解析到 http 块")
	}
	var servers int
	for _, n := range http.Nodes {
		if n.Block && n.Name == "server" {
			servers++
			if got := directAccessLog(n); len(got) != 1 || got[0].Args[0] != "/var/log/nginx/access.log" {
				t.Fatalf("server 的 access_log 解析不对: %+v", got)
			}
		}
	}
	if servers != 1 {
		t.Fatalf("server 块数量应为 1，实际 %d", servers)
	}
	if got := formatKeyOf("$a  \"$b\""); got != "$a $b" {
		t.Fatalf("格式归一化不对: %q", got)
	}
}
