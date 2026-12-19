package config

import (
	"os"
	"runtime"
	"testing"
)

func TestRuntimeFeedsRoundTrip(t *testing.T) {
	// Windows 权限位语义与 Unix 不同，0600 断言仅在 Unix 下有效。
	if runtime.GOOS == "windows" {
		t.Skip("Windows 权限位语义不同，跳过 0600 断言")
	}
	dir := t.TempDir()
	c := Default()
	c.Intel.Feeds = []Feed{{Name: "a", URL: "https://x.example/a"}, {Name: "b", URL: "https://x.example/b", Enabled: true}}

	r := &RuntimeFeeds{Feeds: map[string]FeedRuntime{}}
	on, off := true, false
	r.Feeds["a"] = FeedRuntime{AuthKey: "0123456789abcdef", Enabled: &on}
	r.Feeds["b"] = FeedRuntime{Enabled: &off}
	if err := r.Save(dir); err != nil {
		t.Fatal(err)
	}

	fi, err := os.Stat(RuntimeFeedsPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("覆盖文件权限应为 0600，实际 %o", perm)
	}

	if err := c.ApplyRuntimeFeeds(dir); err != nil {
		t.Fatal(err)
	}
	if !c.Intel.Feeds[0].Enabled || c.Intel.Feeds[0].AuthKey != "0123456789abcdef" {
		t.Fatalf("a 应被启用并带上 key：%+v", c.Intel.Feeds[0])
	}
	if c.Intel.Feeds[1].Enabled {
		t.Fatalf("b 应被显式关掉：%+v", c.Intel.Feeds[1])
	}
}

func TestRuntimeFeedsMissingIsNoop(t *testing.T) {
	c := Default()
	c.Intel.Feeds = []Feed{{Name: "a", Enabled: false}}
	if err := c.ApplyRuntimeFeeds(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if c.Intel.Feeds[0].Enabled {
		t.Fatal("没有覆盖文件时不应改变基线")
	}
}

func TestValidateAuthKey(t *testing.T) {
	bad := []string{"", "short", "has space in key", "line\nbreak", "quote\"key", "中文中文中文中文"}
	for _, k := range bad {
		if err := ValidateAuthKey(k); err == nil {
			t.Fatalf("应拒绝 %q", k)
		}
	}
	good := []string{"0123456789abcdef0123456789abcdef01234567", "AbC-123_xyz.456"}
	for _, k := range good {
		if err := ValidateAuthKey(k); err != nil {
			t.Fatalf("应接受 %q: %v", k, err)
		}
	}
}

func TestMaskKey(t *testing.T) {
	if MaskKey("") != "" {
		t.Fatal("空 key 掩码应为空")
	}
	if got := MaskKey("abcdefgh1234"); got != "****1234" {
		t.Fatalf("掩码应只留尾 4 位，实际 %q", got)
	}
	if got := MaskKey("abc"); got != "****" {
		t.Fatalf("短 key 不应泄露，实际 %q", got)
	}
}
