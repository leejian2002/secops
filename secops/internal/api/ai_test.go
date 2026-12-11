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
		wantEmpty  bool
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
			// 推理模型只回 reasoning、正文为空时，连通性成立：ok=true + empty_content。
			name: "empty-reply",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"","reasoning_content":"..."},"finish_reason":"length"}]}`))
			},
			wantOK: true, wantStatus: 200, wantKind: "", wantEmpty: true,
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
			if out.EmptyContent != tc.wantEmpty {
				t.Fatalf("empty_content 期望 %v，实际 %v（%+v）", tc.wantEmpty, out.EmptyContent, out)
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

// TestAITestFourProtocols 覆盖四种协议的"测试连接"：路径、鉴权头、请求体与响应解析。
// 每种协议都必须打到官方格式的路径上，不能只是换个协议名还发 Chat Completions。
func TestAITestFourProtocols(t *testing.T) {
	const key = "probe-secret-key"
	cases := []struct {
		protocol  string
		basePath  string // Base URL 追加的路径（模拟用户填的根地址）
		wantPath  string
		wantModel string
		reply     string
		checkReq  func(t *testing.T, r *http.Request, body map[string]any)
	}{
		{
			protocol: "openai", basePath: "/v1", wantPath: "/v1/chat/completions", wantModel: "upstream-chat",
			reply: `{"model":"upstream-chat","choices":[{"message":{"role":"assistant","content":"pong"}}],"usage":{"total_tokens":9}}`,
			checkReq: func(t *testing.T, r *http.Request, body map[string]any) {
				if got := r.Header.Get("Authorization"); got != "Bearer "+key {
					t.Fatalf("Chat 应用 Bearer 鉴权，实际 %q", got)
				}
				msgs, _ := body["messages"].([]any)
				if len(msgs) != 1 {
					t.Fatalf("测试连接只应发一条消息，实际 %d", len(msgs))
				}
				first, _ := msgs[0].(map[string]any)
				if first["content"] != "你好" {
					t.Fatalf("内容应为“你好”：%#v", first["content"])
				}
			},
		},
		{
			protocol: "openai-responses", basePath: "/v1", wantPath: "/v1/responses", wantModel: "upstream-responses",
			reply: `{"model":"upstream-responses","output":[{"type":"message","content":[{"type":"output_text","text":"pong"}]}],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}`,
			checkReq: func(t *testing.T, r *http.Request, body map[string]any) {
				if got := r.Header.Get("Authorization"); got != "Bearer "+key {
					t.Fatalf("Responses 应用 Bearer 鉴权，实际 %q", got)
				}
				if _, ok := body["messages"]; ok {
					t.Fatal("Responses 不应发送 messages 字段")
				}
				in, _ := body["input"].([]any)
				if len(in) != 1 {
					t.Fatalf("input 应只有一条 user，实际 %d", len(in))
				}
				item, _ := in[0].(map[string]any)
				if item["role"] != "user" {
					t.Fatalf("input[0].role 应为 user：%#v", item["role"])
				}
				content, _ := item["content"].([]any)
				c0, _ := content[0].(map[string]any)
				if c0["type"] != "input_text" || c0["text"] != "你好" {
					t.Fatalf("input 内容格式不对：%#v", c0)
				}
			},
		},
		{
			protocol: "anthropic", basePath: "/v1", wantPath: "/v1/messages", wantModel: "claude-upstream",
			reply: `{"model":"claude-upstream","content":[{"type":"text","text":"pong"}],"usage":{"input_tokens":5,"output_tokens":2}}`,
			checkReq: func(t *testing.T, r *http.Request, body map[string]any) {
				if got := r.Header.Get("x-api-key"); got != key {
					t.Fatalf("Anthropic 应用 x-api-key，实际 %q", got)
				}
				if got := r.Header.Get("anthropic-version"); got != "2023-06-01" {
					t.Fatalf("Anthropic 必须带 anthropic-version，实际 %q", got)
				}
				if got := r.Header.Get("Authorization"); got != "" {
					t.Fatalf("Anthropic 不应发 Bearer，实际 %q", got)
				}
				if _, ok := body["messages"].([]any); !ok {
					t.Fatalf("Anthropic 应有 messages 数组：%#v", body)
				}
				if body["max_tokens"] != float64(64) {
					t.Fatalf("测试连接应限制输出 64 token，实际 %#v", body["max_tokens"])
				}
			},
		},
		{
			protocol: "gemini", basePath: "/v1beta", wantPath: "/v1beta/models/gemini-2.0-flash:generateContent",
			wantModel: "gemini-2.0-flash-001",
			reply:     `{"candidates":[{"content":{"parts":[{"text":"pong"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":4,"candidatesTokenCount":1,"totalTokenCount":5},"modelVersion":"gemini-2.0-flash-001"}`,
			checkReq: func(t *testing.T, r *http.Request, body map[string]any) {
				if got := r.URL.Query().Get("key"); got != key {
					t.Fatalf("Gemini 应用 ?key= 鉴权，实际 %q", got)
				}
				if got := r.Header.Get("Authorization"); got != "" {
					t.Fatalf("Gemini 不应发 Bearer，实际 %q", got)
				}
				contents, _ := body["contents"].([]any)
				if len(contents) != 1 {
					t.Fatalf("contents 应只有一条，实际 %d", len(contents))
				}
				c0, _ := contents[0].(map[string]any)
				parts, _ := c0["parts"].([]any)
				p0, _ := parts[0].(map[string]any)
				if p0["text"] != "你好" {
					t.Fatalf("Gemini parts 内容不对：%#v", p0)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.protocol, func(t *testing.T) {
			var gotBody map[string]any
			var reqErr string
			mux := http.NewServeMux()
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tc.wantPath {
					reqErr = "path=" + r.URL.Path
				}
				if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
					reqErr = "body: " + err.Error()
				}
				tc.checkReq(t, r, gotBody)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.reply))
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			s := newAITestServer(t)
			s.Cfg.AI.TimeoutSeconds = 5
			body := fmt.Sprintf(`{"protocol":%q,"base_url":%q,"api_key":%q,"models":["gemini-2.0-flash"],"default_model":"gemini-2.0-flash"}`,
				tc.protocol, srv.URL+tc.basePath, key)
			rec := postJSON(t, s.handleAITest, body)
			if rec.Code != http.StatusOK {
				t.Fatalf("测试连接应 200，实际 %d: %s", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), key) {
				t.Fatal("结果里出现了完整 key")
			}
			var out aiTestResult
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if !out.OK {
				t.Fatalf("应连通：%+v", out)
			}
			if reqErr != "" {
				t.Fatalf("请求不符合协议格式：%s", reqErr)
			}
			if out.Protocol != tc.protocol {
				t.Fatalf("协议回显不对：%+v", out)
			}
			if out.EndpointPath != tc.wantPath {
				t.Fatalf("请求路径期望 %q，实际 %q", tc.wantPath, out.EndpointPath)
			}
			if out.Model != tc.wantModel {
				t.Fatalf("应回显上游模型 %q，实际 %q", tc.wantModel, out.Model)
			}
		})
	}
}

// TestAITest404HintPerProtocol 验证 404 的分类提示按协议说清"Base URL 该填到哪一层"。
func TestAITest404HintPerProtocol(t *testing.T) {
	cases := []struct {
		protocol string
		hint     string
	}{
		{"anthropic", "/messages"},
		{"gemini", "/v1beta"},
		{"openai-responses", "/responses"},
		{"openai", "/v2"},
	}
	for _, tc := range cases {
		t.Run(tc.protocol, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"message":"not found"}}`))
			}))
			defer srv.Close()

			s := newAITestServer(t)
			s.Cfg.AI.TimeoutSeconds = 5
			body := fmt.Sprintf(`{"protocol":%q,"base_url":%q,"api_key":"k","models":["m"]}`, tc.protocol, srv.URL+"/v1")
			rec := postJSON(t, s.handleAITest, body)
			var out aiTestResult
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if out.ErrorKind != "base_url" || !strings.Contains(out.Error, tc.hint) {
				t.Fatalf("404 提示应包含 %q：%+v", tc.hint, out)
			}
		})
	}
}
