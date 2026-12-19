package scanwatch

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWhitelistContains 验证白名单从 fw 策略读取 CIDR 并正确匹配 IP。
func TestWhitelistContains(t *testing.T) {
	dir := t.TempDir()
	policyDir := filepath.Join(dir, "policy")
	if err := os.MkdirAll(policyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	// 旧版 allow 字段 + 新版 allow_entries，两者都应被识别。
	body := `{"allow":["127.0.0.1"],"allow_entries":[{"cidrs":["192.168.20.0/24"],"note":"内网"}]}`
	if err := os.WriteFile(filepath.Join(policyDir, "fw.json"), []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}

	wl := LoadWhitelist(policyDir)
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},          // 旧版 allow
		{"192.168.20.55", true},      // 新版 allow_entries CIDR
		{"192.168.20.1", true},       // 网段边界
		{"192.168.19.1", false},      // 网段外
		{"10.0.0.1", false},          // 不在任何 CIDR
		{"not-an-ip", false},         // 非法 IP
	}
	for _, c := range cases {
		if got := wl.Contains(c.ip); got != c.want {
			t.Errorf("Contains(%q) = %v, want %v", c.ip, got, c.want)
		}
	}
}

// TestWhitelistMissingPolicy 策略文件不存在时返回空白名单，不抑制任何 IP。
func TestWhitelistMissingPolicy(t *testing.T) {
	wl := LoadWhitelist(t.TempDir())
	if wl.Contains("127.0.0.1") {
		t.Fatal("策略缺失时应返回空白名单")
	}
}
