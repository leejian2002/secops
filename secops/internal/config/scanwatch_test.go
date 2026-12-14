package config

import "testing"

// TestScanWatchDefaults 覆盖"老配置文件没有 scanwatch 段"时的补默认行为：
// 零值不能被当成"每 0 秒轮询一次"或"窗口 0 秒"。
func TestScanWatchDefaults(t *testing.T) {
	c := Default()
	c.ScanWatch = Config{}.ScanWatch
	if err := c.Validate(); err != nil {
		t.Fatalf("零值 scanwatch 应能被补成默认值: %v", err)
	}
	sw := c.ScanWatch
	if len(sw.Logs) != 1 || sw.Logs[0] != "/var/log/nginx/access.secops.log" {
		t.Fatalf("默认日志源错误: %v", sw.Logs)
	}
	if sw.PollSeconds != 10 || sw.WindowSeconds != 300 || sw.MinRequests != 30 ||
		sw.ErrorRatio != 0.8 || sw.RhythmCV != 0.25 || sw.CooldownMinutes != 30 {
		t.Fatalf("默认阈值错误: %+v", sw)
	}
	if sw.LogFormat != "secops" {
		t.Fatalf("默认日志格式应为 secops，实际 %q", sw.LogFormat)
	}
}

func TestScanWatchValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"相对路径", func(c *Config) { c.ScanWatch.Logs = []string{"access.log"} }},
		{"换行注入", func(c *Config) { c.ScanWatch.Logs = []string{"/var/log/a\nb"} }},
		{"窗口过短", func(c *Config) { c.ScanWatch.WindowSeconds = 5 }},
		{"轮询过长", func(c *Config) { c.ScanWatch.PollSeconds = 600 }},
		{"阈值占比越界", func(c *Config) { c.ScanWatch.ErrorRatio = 1.5 }},
		{"CV 越界", func(c *Config) { c.ScanWatch.RhythmCV = -0.1 }},
		{"日志格式非法", func(c *Config) { c.ScanWatch.LogFormat = "json" }},
		{"日志源过多", func(c *Config) {
			c.ScanWatch.Logs = []string{"/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h", "/i"}
		}},
	}
	for _, tc := range cases {
		c := Default()
		tc.mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s 应被拒绝", tc.name)
		}
	}

	// 重复路径与空项要去重/去空，而不是报错。
	c := Default()
	c.ScanWatch.Logs = []string{"/var/log/a.log", " ", "/var/log/a.log", "/var/log/b.log"}
	if err := c.Validate(); err != nil {
		t.Fatalf("重复日志路径不应报错: %v", err)
	}
	if len(c.ScanWatch.Logs) != 2 {
		t.Fatalf("日志路径应去重去空，实际 %v", c.ScanWatch.Logs)
	}
}
