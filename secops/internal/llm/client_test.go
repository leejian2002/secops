package llm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCompleteSuccess(t *testing.T) {
	var gotAuth string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("请求体不是 JSON: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"choices":[{"message":{"role":"assistant","content":"{\"kind\":\"fail2ban_filter\"}"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}
		}`))
	}))
	defer srv.Close()

	c, err := New(srv.URL+"/v2/chat/completions", "generalv3.5", "secret-key", 2*time.Second, 512)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Complete(context.Background(), "sys", "user")
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer secret-key" {
		t.Fatalf("Authorization 错误: %q", gotAuth)
	}
	if gotBody["model"] != "generalv3.5" {
		t.Fatalf("model 未透传: %#v", gotBody["model"])
	}
	msgs, _ := gotBody["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("messages 数量应为 2，实际 %d", len(msgs))
	}
	if !strings.Contains(res.Content, "fail2ban_filter") {
		t.Fatalf("内容解析失败: %q", res.Content)
	}
	if res.Usage.TotalTokens != 18 {
		t.Fatalf("usage 解析失败: %+v", res.Usage)
	}
}

func TestCompleteRateLimited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"quota exceeded","type":"rate_limit"}}`))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, "m", "k", time.Second, 128)
	_, err := c.Complete(context.Background(), "s", "u")
	if err == nil {
		t.Fatal("429 必须返回错误")
	}
	var he *HTTPError
	if !errors.As(err, &he) {
		t.Fatalf("应为 *HTTPError，实际 %T: %v", err, err)
	}
	if !he.RateLimited() || he.StatusCode != 429 {
		t.Fatalf("限流识别失败: %+v", he)
	}
}

func TestCompleteTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(400 * time.Millisecond)
		_, _ = w.Write([]byte(`{"choices":[]}`))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, "m", "k", 60*time.Millisecond, 128)
	_, err := c.Complete(context.Background(), "s", "u")
	if err == nil {
		t.Fatal("超时必须返回错误")
	}
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("应识别为超时，实际 %v", err)
	}
}

func TestCompleteMalformedJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`not-json`))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, "m", "k", time.Second, 128)
	_, err := c.Complete(context.Background(), "s", "u")
	if err == nil || !strings.Contains(err.Error(), "不是合法 JSON") {
		t.Fatalf("应拒绝非法响应，实际 %v", err)
	}
}

func TestCompleteEmptyChoice(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[]}`))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, "m", "k", time.Second, 128)
	_, err := c.Complete(context.Background(), "s", "u")
	if !errors.Is(err, ErrEmptyReply) {
		t.Fatalf("空 choices 应返回 ErrEmptyReply，实际 %v", err)
	}
}

func TestNewRejectsMissingKey(t *testing.T) {
	if _, err := New("https://example.com/v1/chat/completions", "m", "", time.Second, 64); !errors.Is(err, ErrMissingKey) {
		t.Fatalf("缺 key 应报 ErrMissingKey，实际 %v", err)
	}
	if _, err := New("https://example.com/v1/chat/completions", "m", "a\nb", time.Second, 64); !errors.Is(err, ErrMissingKey) {
		t.Fatalf("key 含换行应拒绝，实际 %v", err)
	}
}

func TestNewRejectsPlainHTTPNonLoopback(t *testing.T) {
	if _, err := New("http://example.com/v2/chat/completions", "m", "k", time.Second, 64); !errors.Is(err, ErrBadEndpoint) {
		t.Fatalf("非回环明文 http 应拒绝，实际 %v", err)
	}
	// 回环 http 允许（本地桩服务）。
	if _, err := New("http://127.0.0.1:8080/v1/chat/completions", "m", "k", time.Second, 64); err != nil {
		t.Fatalf("回环 http 不应被拒绝: %v", err)
	}
}

func TestProbeSendsMinimalRequest(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("请求路径不对: %s", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("请求体不是 JSON: %v", err)
		}
		_, _ = w.Write([]byte(`{"model":"upstream-model","choices":[{"message":{"role":"assistant","content":"你好"}}]}`))
	}))
	defer srv.Close()

	c, err := New(srv.URL+"/v1/chat/completions", "requested-model", "k", 2*time.Second, 512)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Probe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("成功调用应带 200 状态码，实际 %d", res.StatusCode)
	}
	if res.Model != "upstream-model" {
		t.Fatalf("应回显上游模型名，实际 %q", res.Model)
	}
	if gotBody["stream"] != false {
		t.Fatalf("测试连接必须非流式: %#v", gotBody["stream"])
	}
	if gotBody["max_tokens"] != float64(64) {
		t.Fatalf("测试连接应限制输出为 64 token，实际 %#v", gotBody["max_tokens"])
	}
	msgs, _ := gotBody["messages"].([]any)
	if len(msgs) != 1 {
		t.Fatalf("测试连接应只发一条消息，实际 %d", len(msgs))
	}
	first, _ := msgs[0].(map[string]any)
	if first["content"] != "你好" {
		t.Fatalf("测试连接内容应为“你好”，实际 %#v", first["content"])
	}
}

// TestBuildEndpointPerProtocol 校验"Base URL 填到哪一层"的推导口径。
func TestBuildEndpointPerProtocol(t *testing.T) {
	cases := []struct {
		proto   Protocol
		base    string
		model   string
		want    string
		wantErr bool
	}{
		{ProtocolChat, "https://api.openai.com/v1", "gpt-4o-mini", "https://api.openai.com/v1/chat/completions", false},
		{ProtocolChat, "https://api.openai.com/v1/chat/completions", "m", "https://api.openai.com/v1/chat/completions", false},
		{ProtocolResponses, "https://api.openai.com/v1", "gpt-4.1", "https://api.openai.com/v1/responses", false},
		{ProtocolAnthropic, "https://api.anthropic.com/v1", "claude-3-5-sonnet", "https://api.anthropic.com/v1/messages", false},
		{ProtocolGemini, "https://generativelanguage.googleapis.com/v1beta", "gemini-2.0-flash",
			"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent", false},
		{ProtocolGemini, "https://generativelanguage.googleapis.com/v1beta", "models/gemini-2.0-flash",
			"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent", false},
		{ProtocolGemini, "https://generativelanguage.googleapis.com/v1beta", "", "", true},
		{ProtocolChat, "", "m", "", true},
	}
	for _, tc := range cases {
		got, err := BuildEndpoint(tc.proto, tc.base, tc.model)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("%s/%q 应报错，实际 %q", tc.proto, tc.model, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s 推导失败: %v", tc.proto, err)
		}
		if got != tc.want {
			t.Fatalf("%s 期望 %q，实际 %q", tc.proto, tc.want, got)
		}
	}
}

// TestAnthropicRequestAndReply 校验 system 是顶层字段、鉴权是 x-api-key，usage 映射正确。
func TestAnthropicRequestAndReply(t *testing.T) {
	var gotBody map[string]any
	var gotKey, gotVersion, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("x-api-key")
		gotVersion = r.Header.Get("anthropic-version")
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/v1/messages" {
			t.Errorf("路径不对: %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(`{"model":"claude-3-5-sonnet","content":[{"type":"text","text":"{\"name\":\"x\"}"}],"usage":{"input_tokens":9,"output_tokens":4}}`))
	}))
	defer srv.Close()

	c, err := NewClient(Options{
		Protocol: "anthropic", BaseURL: srv.URL + "/v1", Model: "claude-3-5-sonnet",
		Key: "ak-secret", Timeout: 2 * time.Second, MaxTokens: 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Complete(context.Background(), "sys-prompt", "user-msg")
	if err != nil {
		t.Fatal(err)
	}
	if gotKey != "ak-secret" || gotVersion != "2023-06-01" || gotAuth != "" {
		t.Fatalf("鉴权头不对: key=%q version=%q auth=%q", gotKey, gotVersion, gotAuth)
	}
	if gotBody["system"] != "sys-prompt" {
		t.Fatalf("system 应是顶层字段：%#v", gotBody["system"])
	}
	msgs, _ := gotBody["messages"].([]any)
	if len(msgs) != 1 {
		t.Fatalf("Anthropic messages 只应含 user，实际 %d", len(msgs))
	}
	m0, _ := msgs[0].(map[string]any)
	if m0["role"] != "user" {
		t.Fatalf("messages[0].role 应为 user：%#v", m0["role"])
	}
	if res.Usage.PromptTokens != 9 || res.Usage.CompletionTokens != 4 || res.Usage.TotalTokens != 13 {
		t.Fatalf("usage 映射不对: %+v", res.Usage)
	}
	if !strings.Contains(res.Content, `"name"`) {
		t.Fatalf("内容解析失败: %q", res.Content)
	}
	if res.Model != "claude-3-5-sonnet" {
		t.Fatalf("模型回显不对: %q", res.Model)
	}
}

// TestResponsesRequestAndReply 校验 Responses 的 input/output 结构与 usage 映射。
func TestResponsesRequestAndReply(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/responses" {
			t.Errorf("路径不对: %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(`{"model":"gpt-4.1","output":[{"type":"reasoning","content":[]},{"type":"message","content":[{"type":"output_text","text":"{\"kind\":\"fail2ban_filter\"}"}]}],"usage":{"input_tokens":12,"output_tokens":6,"total_tokens":18}}`))
	}))
	defer srv.Close()

	c, err := NewClient(Options{Protocol: "openai-responses", BaseURL: srv.URL + "/v1", Model: "gpt-4.1", Key: "k", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Complete(context.Background(), "sys", "use")
	if err != nil {
		t.Fatal(err)
	}
	in, _ := gotBody["input"].([]any)
	if len(in) != 2 {
		t.Fatalf("system+user 应产生两条 input，实际 %d", len(in))
	}
	sysItem, _ := in[0].(map[string]any)
	if sysItem["role"] != "system" {
		t.Fatalf("第一条应为 system：%#v", sysItem)
	}
	if gotBody["max_output_tokens"] != float64(1024) {
		t.Fatalf("max_output_tokens 应透传默认值，实际 %#v", gotBody["max_output_tokens"])
	}
	if res.Usage.TotalTokens != 18 {
		t.Fatalf("usage 映射不对: %+v", res.Usage)
	}
	if !strings.Contains(res.Content, "fail2ban_filter") {
		t.Fatalf("应只拼 output_text，实际 %q", res.Content)
	}
}

// TestGeminiRequestAndReply 校验 contents/systemInstruction 与 ?key= 鉴权。
func TestGeminiRequestAndReply(t *testing.T) {
	var gotBody map[string]any
	var gotAuth, gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotKey = r.URL.Query().Get("key")
		if r.URL.Path != "/v1beta/models/gemini-2.0-flash:generateContent" {
			t.Errorf("路径不对: %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"role":"model","parts":[{"text":"{\"ok\":true}"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":7,"candidatesTokenCount":3,"totalTokenCount":10},"modelVersion":"gemini-2.0-flash-001"}`))
	}))
	defer srv.Close()

	c, err := NewClient(Options{
		Protocol: "gemini", BaseURL: srv.URL + "/v1beta", Model: "gemini-2.0-flash",
		Key: "gk-secret", Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Complete(context.Background(), "sys", "use")
	if err != nil {
		t.Fatal(err)
	}
	if gotKey != "gk-secret" || gotAuth != "" {
		t.Fatalf("Gemini 应只用 ?key=：key=%q auth=%q", gotKey, gotAuth)
	}
	contents, _ := gotBody["contents"].([]any)
	c0, _ := contents[0].(map[string]any)
	if c0["role"] != "user" {
		t.Fatalf("contents[0].role 应为 user：%#v", c0["role"])
	}
	si, _ := gotBody["systemInstruction"].(map[string]any)
	if si == nil {
		t.Fatal("system 应放进 systemInstruction")
	}
	if res.Usage.TotalTokens != 10 || res.Model != "gemini-2.0-flash-001" {
		t.Fatalf("响应解析不对: %+v model=%q", res.Usage, res.Model)
	}
}

// TestProtocolErrorBranches 覆盖各协议"200 但 body 带 error"与空内容。
func TestProtocolErrorBranches(t *testing.T) {
	cases := []struct {
		proto string
		body  string
		want  string
	}{
		{"openai", `{"error":{"message":"bad model","type":"invalid_request"}}`, "bad model"},
		{"openai-responses", `{"error":{"message":"bad input","type":"invalid_request"}}`, "bad input"},
		{"anthropic", `{"type":"error","error":{"type":"invalid_request_error","message":"max_tokens required"}}`, "max_tokens required"},
		{"gemini", `{"error":{"code":400,"message":"API key not valid","status":"INVALID_ARGUMENT"}}`, "API key not valid"},
	}
	for _, tc := range cases {
		t.Run(tc.proto, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			c, err := NewClient(Options{Protocol: tc.proto, BaseURL: srv.URL + "/v1", Model: "m", Key: "k", Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Complete(context.Background(), "s", "u")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("应返回上游错误 %q，实际 %v", tc.want, err)
			}
		})
	}
	// 空候选/空内容统一是 ErrEmptyReply。
	for _, proto := range []string{"openai", "openai-responses", "anthropic", "gemini"} {
		t.Run("empty-"+proto, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{}`))
			}))
			defer srv.Close()
			c, err := NewClient(Options{Protocol: proto, BaseURL: srv.URL + "/v1", Model: "m", Key: "k", Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Complete(context.Background(), "s", "u"); !errors.Is(err, ErrEmptyReply) {
				t.Fatalf("%s 空响应应为 ErrEmptyReply，实际 %v", proto, err)
			}
		})
	}
}

// TestProbeAllowsEmptyContent 复现真机现象：推理模型（spark-x2.6）在小输出上限下
// 把额度全花在 reasoning_content 上，正文为空。Probe 应判定"连通"，Complete 仍必须报空。
func TestProbeAllowsEmptyContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"model":"spark-x2.6","choices":[{"message":{"role":"assistant","content":"","reasoning_content":"思考中"},"finish_reason":"length"}],"usage":{"completion_tokens":64,"prompt_tokens":21,"total_tokens":85}}`))
	}))
	defer srv.Close()

	c, err := NewClient(Options{Protocol: "spark", BaseURL: srv.URL + "/v2", Model: "spark-x2.6", Key: "k", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Probe(context.Background())
	if err != nil {
		t.Fatalf("空正文不应让测试连接失败: %v", err)
	}
	if !res.EmptyContent || res.StatusCode != 200 || res.Model != "spark-x2.6" {
		t.Fatalf("应标记空正文并回显模型：%+v", res)
	}
	if _, err := c.Complete(context.Background(), "s", "u"); !errors.Is(err, ErrEmptyReply) {
		t.Fatalf("规则生成仍必须拒绝空正文，实际 %v", err)
	}
}

// TestSparkThinkingDisabled 验证 spark-* 推理模型会显式关闭 thinking，
// 避免长 prompt 下正文为空；普通 OpenAI 兼容模型不带该字段。
func TestSparkThinkingDisabled(t *testing.T) {
	cases := []struct {
		model string
		want  bool
	}{
		{"spark-x2.6", true},
		{"gpt-4o-mini", false},
	}
	for _, tc := range cases {
		t.Run(tc.model, func(t *testing.T) {
			var gotBody map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewDecoder(r.Body).Decode(&gotBody)
				_, _ = w.Write([]byte(`{"model":"` + tc.model + `","choices":[{"message":{"role":"assistant","content":"{\"ok\":true}"}}]}`))
			}))
			defer srv.Close()
			c, err := NewClient(Options{Protocol: "openai", BaseURL: srv.URL + "/v1", Model: tc.model, Key: "k", Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Complete(context.Background(), "s", "u"); err != nil {
				t.Fatal(err)
			}
			th, ok := gotBody["thinking"].(map[string]any)
			if tc.want {
				if !ok || th["type"] != "disabled" {
					t.Fatalf("spark 模型应发送 thinking.type=disabled: %#v", gotBody)
				}
			} else if ok {
				t.Fatalf("普通模型不应发送 thinking 字段: %#v", gotBody)
			}
		})
	}
}

func TestNormalizeProtocolAliases(t *testing.T) {
	for _, legacy := range []string{"", "openai", "spark", "custom"} {
		if p, err := NormalizeProtocol(legacy); err != nil || p != ProtocolChat {
			t.Fatalf("%q 应归一到 Chat 兼容族，得到 %q err=%v", legacy, p, err)
		}
	}
	for _, p := range []string{"openai-responses", "anthropic", "gemini"} {
		if got, err := NormalizeProtocol(p); err != nil || string(got) != p {
			t.Fatalf("%q 归一失败: %q %v", p, got, err)
		}
	}
	if _, err := NormalizeProtocol("bogus"); err == nil {
		t.Fatal("未知协议应报错")
	}
}
