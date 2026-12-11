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
	if gotBody["max_tokens"] != float64(16) {
		t.Fatalf("测试连接应限制输出为 16 token，实际 %#v", gotBody["max_tokens"])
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
