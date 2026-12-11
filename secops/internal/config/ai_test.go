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
	if err := c.Validate(); err == nil {
		t.Fatal("启用 AI 但 model 为空必须拒绝")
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
