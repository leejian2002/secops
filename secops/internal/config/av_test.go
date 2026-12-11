package config

import "testing"

// TestAVScanYaraValidation 校验第二个引擎与实时监控的配置口径：
// 枚举值非法要在启动时就拒绝，而不是扫描时才发现。
func TestAVScanYaraValidation(t *testing.T) {
	for _, mode := range []string{"", "auto", "on", "off", "AUTO"} {
		c := Default()
		c.AV.ScanYara = mode
		if err := c.Validate(); err != nil {
			t.Fatalf("%q 应被接受：%v", mode, err)
		}
		if mode == "AUTO" && c.AV.ScanYara != "auto" {
			t.Fatalf("应归一化为小写，实际 %q", c.AV.ScanYara)
		}
	}
	c := Default()
	c.AV.ScanYara = "yara-only"
	if err := c.Validate(); err == nil {
		t.Fatal("非法 scan_yara 必须拒绝")
	}

	c = Default()
	c.AV.YaraRulesDirs = []string{"relative/dir"}
	if err := c.Validate(); err == nil {
		t.Fatal("规则目录必须是绝对路径")
	}

	c = Default()
	c.AV.RealtimeEnabled = true
	c.AV.RealtimeExclude = []string{"relative"}
	if err := c.Validate(); err == nil {
		t.Fatal("realtime_exclude 必须是绝对路径")
	}

	c = Default()
	c.AV.RealtimeDebounceMS = 50
	if err := c.Validate(); err == nil {
		t.Fatal("debounce 太小应拒绝（会放大事件量）")
	}

	c = Default()
	c.AV.RealtimeMaxQueue = 4
	if err := c.Validate(); err == nil {
		t.Fatal("队列上限太小应拒绝")
	}
}
