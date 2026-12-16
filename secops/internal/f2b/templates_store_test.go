package f2b

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestTemplateStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st := &TemplateStore{Version: 1}
	st.SetOverride("sshd", TemplatePatch{LogPath: strPtr("/opt/app/auth.log")})
	st.UpsertCustom(CustomTemplate{
		Params: Params{Name: "myapp", Filter: "myapp", LogPath: "/opt/app/login.log",
			MaxRetry: 3, FindTime: 300, BanTime: 3600, Port: "8080", Enabled: false},
		FilterText: "[Definition]\nfailregex = ^<HOST> login failed\n",
	})
	st.MarkRemoved("wordpress-auth")
	if err := st.Save(dir); err != nil {
		t.Fatalf("保存失败: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(TemplateStorePath(dir))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("模板设置文件权限应为 0600，实际 %o", fi.Mode().Perm())
		}
	}

	got, err := LoadTemplateStore(dir)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	set := MergeTemplates(got)
	if p := set.Templates["sshd"]; p.LogPath != "/opt/app/auth.log" {
		t.Errorf("内置模板的 logpath 覆盖没生效: %q", p.LogPath)
	}
	if _, ok := set.Templates["wordpress-auth"]; ok {
		t.Error("已删除的内置模板不应再出现在列表里")
	}
	my, ok := set.Templates["myapp"]
	if !ok {
		t.Fatal("手工新增的模板没合并进来")
	}
	if !set.Custom["myapp"] || my.MaxRetry != 3 || my.LogPath != "/opt/app/login.log" {
		t.Errorf("自定义模板字段不对: %+v custom=%v", my, set.Custom["myapp"])
	}
	if my.Action != "nftables-multiport" {
		t.Errorf("自定义模板应默认显式 nftables，实际 %q", my.Action)
	}
	if !strings.Contains(set.FilterText["myapp"], "<HOST>") {
		t.Errorf("自建规则没有合并：%q", set.FilterText["myapp"])
	}
}

func TestTemplateStoreDefaultsAndRestore(t *testing.T) {
	st := &TemplateStore{Version: 1}
	st.MarkRemoved("sshd")
	if !st.IsRemoved("sshd") {
		t.Fatal("MarkRemoved 未生效")
	}
	st.MarkRemoved("sshd")
	if len(st.Removed) != 1 {
		t.Errorf("MarkRemoved 应幂等，实际 %v", st.Removed)
	}
	st.Restore("sshd")
	if st.IsRemoved("sshd") {
		t.Error("Restore 未生效")
	}

	set := MergeTemplates(nil)
	if len(set.Templates) != len(Templates()) {
		t.Errorf("store 为 nil 时应等价于内置模板：%d != %d", len(set.Templates), len(Templates()))
	}
}

func TestCustomTemplateValidate(t *testing.T) {
	base := CustomTemplate{Params: Params{Name: "myapp", Filter: "myapp",
		LogPath: "/opt/app/login.log", MaxRetry: 5, FindTime: 600, BanTime: 3600}}
	if err := base.Validate(); err != nil {
		t.Fatalf("合法模板应通过: %v", err)
	}

	cases := []struct {
		name string
		mut  func(*CustomTemplate)
		want string
	}{
		{"相对日志路径", func(c *CustomTemplate) { c.LogPath = "logs/app.log" }, "绝对路径"},
		{"日志路径带换行", func(c *CustomTemplate) { c.LogPath = "/opt/a\n[sshd]" }, "换行"},
		{"filter 名非法", func(c *CustomTemplate) { c.Filter = "My App" }, "filter 名非法"},
		{"规则缺 Definition", func(c *CustomTemplate) { c.FilterText = "failregex = ^<HOST> x" }, "[Definition]"},
		{"规则缺 HOST", func(c *CustomTemplate) { c.FilterText = "[Definition]\nfailregex = ^1.2.3.4 x" }, "<HOST>"},
	}
	for _, tc := range cases {
		c := base
		tc.mut(&c)
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s 应被拒且提示 %q，实际 %v", tc.name, tc.want, err)
		}
	}
}

func TestRemoveJailFilesAndRollback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("需要 shell 脚本桩 fail2ban-client")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	jailDir := filepath.Join(dir, "jail.d")
	filterDir := filepath.Join(dir, "filter.d")
	if err := os.MkdirAll(jailDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filterDir, 0o755); err != nil {
		t.Fatal(err)
	}
	jailPath := filepath.Join(jailDir, "wordpress-auth.local")
	filterPath := filepath.Join(filterDir, "wordpress-auth.conf")
	newFilter := "# secops：自建\n[Definition]\nfailregex = ^<HOST> - .* \"POST /wp-login\\.php HTTP/[0-9.]+\" (?:200|302)\n"
	if err := os.WriteFile(jailPath, []byte("[wordpress-auth]\nenabled = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filterPath, []byte(newFilter), 0o644); err != nil {
		t.Fatal(err)
	}
	// 发行版同名 filter（内容不同）不能被删。
	distroFilter := filepath.Join(filterDir, "keep-me.conf")
	if err := os.WriteFile(distroFilter, []byte("[Definition]\nfailregex = ^<HOST> other\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	writeStub := func(exit int) {
		script := "#!/bin/sh\nexit " + strconv.Itoa(exit) + "\n"
		if err := os.WriteFile(filepath.Join(bin, "fail2ban-client"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeStub(0)

	p := Templates()["wordpress-auth"]
	res, err := Remove(p, RemoveOptions{FilterDir: filterDir, JailDir: jailDir, FilterText: newFilter, Reload: true})
	if err != nil {
		t.Fatalf("删除失败: %v", err)
	}
	if !res.Tested || !res.Reloaded {
		t.Errorf("删除应通过 -t 并 reload：%+v", res)
	}
	for _, p := range []string{jailPath, filterPath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s 应已删除", p)
		}
	}
	if _, err := os.Stat(distroFilter); err != nil {
		t.Errorf("不应删掉内容不同的同名 filter: %v", err)
	}

	// -t 失败必须把文件恢复回去，不能删一半。
	if err := os.WriteFile(jailPath, []byte("[wordpress-auth]\nenabled = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeStub(1)
	if _, err := Remove(p, RemoveOptions{FilterDir: filterDir, JailDir: jailDir}); err == nil {
		t.Fatal("-t 失败时应返回错误")
	}
	if _, err := os.Stat(jailPath); err != nil {
		t.Errorf("校验失败后应恢复 jail 文件: %v", err)
	}
}

func strPtr(s string) *string { return &s }
