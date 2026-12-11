package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAIValidate(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatalf("默认配置（AI 关闭）不应报错: %v", err)
	}
	c.AI.Enabled = true
	c.AI.Model = "generalv3.5"
	c.AI.Endpoint = "https://spark-api-open.xf-yun.com/v2/chat/completions"
	if err := c.Validate(); err != nil {
		t.Fatalf("合法 https endpoint 不应报错: %v", err)
	}

	c.AI.Endpoint = "http://example.com/v2/chat/completions"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "回环") {
		t.Fatalf("明文公网 http 必须拒绝，实际 %v", err)
	}

	c.AI.Endpoint = "http://127.0.0.1:8080/v1/chat/completions"
	if err := c.Validate(); err != nil {
		t.Fatalf("回环 http 应允许（本地桩）: %v", err)
	}

	c.AI.Endpoint = "https://user:pass@example.com/v1/chat/completions"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "用户名") {
		t.Fatalf("endpoint 带凭据必须拒绝，实际 %v", err)
	}

	c.AI.Endpoint = "https://example.com/v1/chat/completions"
	c.AI.Model = ""
	c.AI.Models = nil
	if err := c.Validate(); err == nil {
		t.Fatal("启用 AI 但没有任何模型必须拒绝")
	}
}

func TestAIKeyEnvPrecedence(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "ai.key")
	if err := os.WriteFile(keyFile, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := Default()
	c.AI.KeyFile = keyFile
	c.AI.KeyEnv = "SECOPS_TEST_AI_KEY"
	t.Setenv("SECOPS_TEST_AI_KEY", "from-env")

	k, err := c.AIKey()
	if err != nil {
		t.Fatal(err)
	}
	if k != "from-env" {
		t.Fatalf("环境变量应优先，实际 %q", k)
	}

	t.Setenv("SECOPS_TEST_AI_KEY", "")
	k, err = c.AIKey()
	if err != nil {
		t.Fatal(err)
	}
	if k != "from-file" {
		t.Fatalf("环境变量为空时应回退文件，实际 %q", k)
	}
}

func TestAIKeyMissing(t *testing.T) {
	c := Default()
	c.AI.KeyFile = filepath.Join(t.TempDir(), "nope")
	c.AI.KeyEnv = "SECOPS_TEST_AI_KEY_MISSING"
	t.Setenv("SECOPS_TEST_AI_KEY_MISSING", "")
	_, err := c.AIKey()
	if err == nil || !strings.Contains(err.Error(), "缺少模型 key") {
		t.Fatalf("缺 key 必须明确报错，实际 %v", err)
	}
}

func TestAIKeyFilePermission(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 权限位语义不同")
	}
	p := filepath.Join(t.TempDir(), "ai.key")
	if err := os.WriteFile(p, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := Default()
	c.AI.KeyFile = p
	c.AI.KeyEnv = ""
	if _, err := c.AIKey(); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("key 文件权限过宽必须拒绝，实际 %v", err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AIKey(); err != nil {
		t.Fatalf("0600 key 文件应可读: %v", err)
	}
}

func TestAIProtocolAndEndpointNormalization(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatalf("默认配置应通过: %v", err)
	}
	if c.AI.Protocol != AIProtocolOpenAI {
		t.Fatalf("默认协议应为 openai，实际 %q", c.AI.Protocol)
	}
	if c.AI.BaseURL != "https://api.openai.com/v1" {
		t.Fatalf("openai 默认 base_url 不对: %q", c.AI.BaseURL)
	}
	if c.AI.Endpoint != "https://api.openai.com/v1/chat/completions" {
		t.Fatalf("endpoint 未按 base_url 派生: %q", c.AI.Endpoint)
	}

	c = Default()
	c.AI.Protocol = AIProtocolSpark
	c.AI.BaseURL = ""
	c.AI.Endpoint = ""
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.AI.BaseURL != "https://maas-api.cn-huabei-1.xf-yun.com/v2" {
		t.Fatalf("星火默认 base_url 不对: %q", c.AI.BaseURL)
	}
	if c.AI.Endpoint != "https://maas-api.cn-huabei-1.xf-yun.com/v2/chat/completions" {
		t.Fatalf("星火 endpoint 不对: %q", c.AI.Endpoint)
	}

	// 已是完整地址时不重复拼接。
	c = Default()
	c.AI.Protocol = AIProtocolCustom
	c.AI.BaseURL = "https://llm.example.com/v1/chat/completions"
	c.AI.Endpoint = ""
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.AI.Endpoint != "https://llm.example.com/v1/chat/completions" {
		t.Fatalf("完整地址被重复拼接: %q", c.AI.Endpoint)
	}

	// 旧配置只有 endpoint：反推 base_url，并按主机名识别协议。
	c = Default()
	c.AI.Protocol = ""
	c.AI.BaseURL = ""
	c.AI.Endpoint = "https://spark-api-open.xf-yun.com/v2/chat/completions"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.AI.Protocol != AIProtocolSpark {
		t.Fatalf("旧星火 endpoint 应识别为 spark，实际 %q", c.AI.Protocol)
	}
	if c.AI.BaseURL != "https://spark-api-open.xf-yun.com/v2" {
		t.Fatalf("旧 endpoint 反推 base_url 不对: %q", c.AI.BaseURL)
	}

	if _, err := NormalizeAIProtocol("bogus"); err == nil {
		t.Fatal("未知协议必须拒绝")
	}
	for _, p := range []string{AIProtocolResponses, AIProtocolAnthropic, AIProtocolGemini} {
		if got, err := NormalizeAIProtocol(p); err != nil || got != p {
			t.Fatalf("%q 应被接受，得到 %q err=%v", p, got, err)
		}
	}
}

// TestAIProtocolEndpointDerivation 校验四种协议的默认 Base URL 与真实路径推导，
// 切换协议后不能再沿用上一种协议的旧 endpoint。
func TestAIProtocolEndpointDerivation(t *testing.T) {
	cases := []struct {
		protocol string
		model    string
		wantBase string
		wantEP   string
	}{
		{AIProtocolOpenAI, "gpt-4o-mini", "https://api.openai.com/v1", "https://api.openai.com/v1/chat/completions"},
		{AIProtocolResponses, "gpt-4.1", "https://api.openai.com/v1", "https://api.openai.com/v1/responses"},
		{AIProtocolAnthropic, "claude-3-5-sonnet", "https://api.anthropic.com/v1", "https://api.anthropic.com/v1/messages"},
		{AIProtocolGemini, "gemini-2.0-flash", "https://generativelanguage.googleapis.com/v1beta",
			"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"},
	}
	for _, tc := range cases {
		c := Default()
		c.AI.Enabled = true
		c.AI.Protocol = tc.protocol
		c.AI.BaseURL = ""
		if !AIProtocolChatFamily(tc.protocol) {
			// 模拟切换协议前遗留的 Chat 路径：不能被拿来反推 base_url。
			c.AI.Endpoint = "https://stale.example.com/v1/chat/completions"
		}
		c.AI.Models = []string{tc.model}
		c.AI.KeyRuntime = "k"
		if err := c.Validate(); err != nil {
			t.Fatalf("%s: %v", tc.protocol, err)
		}
		if c.AI.BaseURL != tc.wantBase {
			t.Fatalf("%s 默认 Base URL 期望 %q，实际 %q", tc.protocol, tc.wantBase, c.AI.BaseURL)
		}
		if c.AI.Endpoint != tc.wantEP {
			t.Fatalf("%s endpoint 期望 %q，实际 %q", tc.protocol, tc.wantEP, c.AI.Endpoint)
		}
	}
	// Chat 兼容族允许显式自定义 endpoint（历史配置不改也能用）。
	c := Default()
	c.AI.Enabled = true
	c.AI.Protocol = AIProtocolSpark
	c.AI.Endpoint = "https://spark-api-open.xf-yun.com/v2/chat/completions"
	c.AI.Models = []string{"spark-x2.6"}
	c.AI.KeyRuntime = "k"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.AI.Endpoint != "https://spark-api-open.xf-yun.com/v2/chat/completions" {
		t.Fatalf("chat 家族的显式 endpoint 应保留，实际 %q", c.AI.Endpoint)
	}
}

func TestAIKeyRuntimePrecedence(t *testing.T) {
	c := Default()
	c.AI.KeyEnv = "SECOPS_TEST_AI_KEY_RUNTIME"
	t.Setenv("SECOPS_TEST_AI_KEY_RUNTIME", "from-env")
	c.AI.KeyRuntime = "from-web"

	k, src, err := c.AIKeySource()
	if err != nil {
		t.Fatal(err)
	}
	if k != "from-web" || src != "web" {
		t.Fatalf("管理台保存的 key 应最优先，实际 %q/%q", k, src)
	}

	c.AI.KeyRuntime = ""
	k, src, err = c.AIKeySource()
	if err != nil {
		t.Fatal(err)
	}
	if k != "from-env" || src != "env" {
		t.Fatalf("没有运行期 key 时应回退环境变量，实际 %q/%q", k, src)
	}
}

func TestRuntimeSettingsAIApply(t *testing.T) {
	dir := t.TempDir()
	proto := AIProtocolSpark
	base := "https://maas-api.cn-huabei-1.xf-yun.com/v2"
	key := "sk-runtime"
	models := []string{"generalv3.5", "generalv4"}
	def := "generalv4"

	rt := &RuntimeSettings{AI: AISettings{
		Protocol: &proto, BaseURL: &base, Key: &key, Models: &models, DefaultModel: &def,
	}}
	if err := rt.Save(dir); err != nil {
		t.Fatal(err)
	}

	c := Default()
	if err := c.ApplyRuntimeSettings(dir); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.AI.Protocol != AIProtocolSpark || c.AI.BaseURL != base {
		t.Fatalf("协议/base_url 未被覆盖: %+v", c.AI)
	}
	if c.AI.Endpoint != base+"/chat/completions" {
		t.Fatalf("endpoint 未重新派生: %q", c.AI.Endpoint)
	}
	if c.AI.Model != def || len(c.AI.Models) != 2 {
		t.Fatalf("模型列表/默认模型未被覆盖: %+v", c.AI)
	}
	if c.AI.KeyRuntime != key {
		t.Fatal("运行期 key 未被应用")
	}
}
