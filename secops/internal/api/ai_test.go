package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"secops/internal/config"
)

func newAITestServer(t *testing.T) *Server {
	t.Helper()
	s := newSettingsTestServer(t)
	s.Cfg.AI.KeyEnv = "SECOPS_TEST_AI_KEY_ABSENT"
	t.Setenv("SECOPS_TEST_AI_KEY_ABSENT", "")
	s.Cfg.AI.KeyFile = filepath.Join(t.TempDir(), "absent.key")
	return s
}

func TestAISettingsValidation(t *testing.T) {
	s := newAITestServer(t)
	bad := []string{
		`{"protocol":"bogus","models":["m"]}`,
		`{"protocol":"custom","base_url":"","models":["m"]}`,
		`{"protocol":"openai","base_url":"http://example.com/v1","models":["m"]}`,
		`{"protocol":"openai","models":["m"],"default_model":"other"}`,
		`{"protocol":"openai","models":["bad model"]}`,
	}
	for _, body := range bad {
		rec := postJSON(t, s.handleAISettings, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("非法配置应 400，body=%s 实际 %d: %s", body, rec.Code, rec.Body.String())
		}
	}
	// 空模型列表在 AI 未启用时允许（用于清空配置）。
	rec := postJSON(t, s.handleAISettings, `{"protocol":"openai","models":[]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("未启用时清空模型应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
}

func TestAISettingsSaveNoSecretLeak(t *testing.T) {
	s := newAITestServer(t)
	const key = "sk-live-SECRET-tail1234"
	body := `{"protocol":"openai","base_url":"https://api.openai.com/v1","api_key":"` + key + `",` +
		`"models":["gpt-4o-mini","gpt-4o"],"default_model":"gpt-4o-mini"}`

	rec := postJSON(t, s.handleAISettings, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("合法配置应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), key) || strings.Contains(rec.Body.String(), "SECRET") {
		t.Fatalf("响应里出现了完整 key：%s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"has_key":true`) || !strings.Contains(rec.Body.String(), "****1234") {
		t.Fatalf("应只回显 key 尾号：%s", rec.Body.String())
	}

	if s.Cfg.AI.KeyRuntime != key {
		t.Fatal("内存配置应保存 key（否则紧接着的测试连接无法复用）")
	}
	if s.Cfg.AI.Endpoint != "https://api.openai.com/v1/chat/completions" {
		t.Fatalf("endpoint 派生不对: %q", s.Cfg.AI.Endpoint)
	}

	rt, err := config.LoadRuntimeSettings(s.Paths.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if rt.AI.Key == nil || *rt.AI.Key != key {
		t.Fatal("运行期设置应持久化 key（文件 0600）")
	}
	if rt.AI.Models == nil || len(*rt.AI.Models) != 2 || rt.AI.DefaultModel == nil || *rt.AI.DefaultModel != "gpt-4o-mini" {
		t.Fatalf("运行期模型列表/默认模型不对: %+v", rt.AI)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(config.RuntimeSettingsPath(s.Paths.StateDir))
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("运行期设置权限应为 0600，实际 %o", perm)
		}
	}

	// GET 不回显明文。
	rec = getJSON(t, s.handleAISettings, "/api/v1/ai/settings")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET 应 200，实际 %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), key) || strings.Contains(rec.Body.String(), "SECRET") {
		t.Fatalf("GET 不应回显 key：%s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"key_source":"web"`) {
		t.Fatalf("应标明 key 来自管理台：%s", rec.Body.String())
	}

	// 审计只记协议/主机名/模型，不记 key。
	auditBytes, err := os.ReadFile(s.Paths.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	auditText := string(auditBytes)
	if strings.Contains(auditText, key) || strings.Contains(auditText, "SECRET") {
		t.Fatal("审计日志里出现了完整 key")
	}
	for _, want := range []string{"ai.settings.update", "api.openai.com", "gpt-4o-mini"} {
		if !strings.Contains(auditText, want) {
			t.Fatalf("审计应包含 %q：%s", want, auditText)
		}
	}
}

func TestAITestConnectionBranches(t *testing.T) {
	cases := []struct {
		name       string
		handler    http.HandlerFunc
		wantOK     bool
		wantStatus int
		wantKind   string
	}{
		{
			name: "success",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
					t.Errorf("测试连接应请求 chat/completions，实际 %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if got := r.Header.Get("Authorization"); got != "Bearer probe-secret-key" {
					t.Errorf("Authorization 未带 key: %q", got)
				}
				_, _ = w.Write([]byte(`{"model":"upstream-model","choices":[{"message":{"role":"assistant","content":"你好"}}]}`))
			},
			wantOK: true, wantStatus: http.StatusOK,
		},
		{
			name: "401",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"message":"invalid api key"}}`))
			},
			wantStatus: http.StatusUnauthorized, wantKind: "auth",
		},
		{
			name: "403",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
			wantStatus: http.StatusForbidden, wantKind: "auth",
		},
		{
			name: "404",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
			},
			wantStatus: http.StatusNotFound, wantKind: "base_url",
		},
		{
			name: "429",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusTooManyRequests)
			},
			wantStatus: http.StatusTooManyRequests, wantKind: "rate_limit",
		},
		{
			name: "empty-reply",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"choices":[]}`))
			},
			wantStatus: 0, wantKind: "response",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			s := newAITestServer(t)
			s.Cfg.AI.TimeoutSeconds = 5
			body := fmt.Sprintf(`{"protocol":"custom","base_url":%q,"api_key":"probe-secret-key","models":["m1"]}`, srv.URL)

			rec := postJSON(t, s.handleAITest, body)
			if rec.Code != http.StatusOK {
				t.Fatalf("测试连接应返回 200（结构化结果），实际 %d: %s", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "probe-secret-key") {
				t.Fatal("测试结果里出现了完整 key")
			}
			var out aiTestResult
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if out.OK != tc.wantOK {
				t.Fatalf("ok 期望 %v，实际 %v（%+v）", tc.wantOK, out.OK, out)
			}
			if out.Status != tc.wantStatus {
				t.Fatalf("状态码期望 %d，实际 %d（%+v）", tc.wantStatus, out.Status, out)
			}
			if out.ErrorKind != tc.wantKind {
				t.Fatalf("错误分类期望 %q，实际 %q（%+v）", tc.wantKind, out.ErrorKind, out)
			}
			if out.EndpointHost == "" || out.ModelRequested != "m1" {
				t.Fatalf("结果缺少主机名/模型: %+v", out)
			}
			if out.DurationMS < 0 {
				t.Fatalf("耗时不能为负: %+v", out)
			}
			if tc.name == "success" && out.Model != "upstream-model" {
				t.Fatalf("应展示上游返回的模型名，实际 %q", out.Model)
			}
			if tc.name == "404" && !strings.Contains(out.Error, "/v2") {
				t.Fatalf("404 提示应包含星火 /v2 排障建议：%s", out.Error)
			}
			if tc.name == "401" && !strings.Contains(out.Error, "API Key") {
				t.Fatalf("401 提示应指向 key/权限：%s", out.Error)
			}

			// 测试连接不落库：不写运行期设置文件。
			if _, err := os.Stat(config.RuntimeSettingsPath(s.Paths.StateDir)); !os.IsNotExist(err) {
				t.Fatalf("测试连接不应写运行期设置文件（err=%v）", err)
			}
			auditBytes, err := os.ReadFile(s.Paths.AuditPath)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(auditBytes), "probe-secret-key") {
				t.Fatal("测试连接审计里出现了完整 key")
			}
		})
	}
}

func TestAITestTimeoutAndNetworkFailure(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(1200 * time.Millisecond)
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"late"}}]}`))
		}))
		defer srv.Close()
		s := newAITestServer(t)
		s.Cfg.AI.TimeoutSeconds = 1
		body := fmt.Sprintf(`{"protocol":"custom","base_url":%q,"api_key":"probe-secret-key","models":["m1"]}`, srv.URL)
		rec := postJSON(t, s.handleAITest, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("超时应返回 200 结构化结果，实际 %d: %s", rec.Code, rec.Body.String())
		}
		var out aiTestResult
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.OK || out.ErrorKind != "timeout" {
			t.Fatalf("应识别为超时：%+v", out)
		}
	})

	t.Run("connection-refused", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		url := srv.URL
		srv.Close() // 端口已关闭 → 连接失败

		s := newAITestServer(t)
		body := fmt.Sprintf(`{"protocol":"custom","base_url":%q,"api_key":"probe-secret-key","models":["m1"]}`, url)
		rec := postJSON(t, s.handleAITest, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("连接失败应返回 200 结构化结果，实际 %d: %s", rec.Code, rec.Body.String())
		}
		var out aiTestResult
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.OK || out.ErrorKind != "network" {
			t.Fatalf("应识别为连接失败：%+v", out)
		}
	})
}

func TestAITestRequiresModel(t *testing.T) {
	s := newAITestServer(t)
	rec := postJSON(t, s.handleAITest, `{"protocol":"openai","models":[]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("没有模型时应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "模型") {
		t.Fatalf("应提示先填模型：%s", rec.Body.String())
	}
}
