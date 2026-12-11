// Package llm 提供 OpenAI Chat Completions 兼容的最小客户端。
//
// 兼容目标：一套代码既能指向 OpenAI 风格服务，也能指向讯飞星火 MaaS 的
// /v2/chat/completions。这里只实现规则工厂需要的非流式单轮消息，
// 不引入任何第三方 SDK（项目约束：纯 Go、可离线交叉编译）。
//
// 安全约束：
//   - key 只通过构造参数传入（来源由 config.AIKey 解析），不会出现在错误信息里；
//   - 请求体与响应体都有大小上限，避免异常上游把内存吃光；
//   - 非 2xx、429、超时都翻译成可判别错误，调用方据此审计与提示。
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxResponseBytes 是单次响应体上限。规则草案是短 JSON，4 MiB 足够。
const maxResponseBytes = 4 << 20

// 可判别错误。
var (
	ErrMissingKey   = errors.New("缺少模型 key")
	ErrTimeout      = errors.New("模型调用超时")
	ErrEmptyReply   = errors.New("模型返回空内容")
	ErrBadEndpoint  = errors.New("ai.endpoint 配置非法")
	ErrResponseSize = errors.New("模型响应体过大")
)

// Message 是 Chat Completions 的一条消息。
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Usage 是上游返回的 token 统计（部分服务不返回，保持零值）。
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// Result 是一次成功调用。
type Result struct {
	Content  string
	Usage    Usage
	Duration time.Duration
	// StatusCode 是上游 HTTP 状态码（用于管理台"测试连接"展示进度/排障）。
	StatusCode int
	// Model 是上游响应里回显的模型名（部分服务不返回，此时回退为请求的模型名）。
	Model string
}

// HTTPError 表示上游返回了非 2xx。
type HTTPError struct {
	StatusCode int
	Body       string
}

func (e *HTTPError) Error() string {
	body := strings.TrimSpace(e.Body)
	if len(body) > 300 {
		body = body[:300] + "…"
	}
	if body == "" {
		return fmt.Sprintf("模型返回 HTTP %d", e.StatusCode)
	}
	return fmt.Sprintf("模型返回 HTTP %d: %s", e.StatusCode, body)
}

// RateLimited 用于区分 429（可提示稍后重试/配额耗尽）。
func (e *HTTPError) RateLimited() bool { return e.StatusCode == http.StatusTooManyRequests }

// Client 是一个模型客户端；零值不可用，必须经 New 构造。
type Client struct {
	endpoint    string
	model       string
	key         string
	http        *http.Client
	maxTokens   int
	temperature float64
}

// New 校验 endpoint/model/key 并构造客户端。
//
// endpoint 允许 https，或指向回环地址的 http（仅用于本地桩服务/单测）。
func New(endpoint, model, key string, timeout time.Duration, maxTokens int) (*Client, error) {
	if strings.TrimSpace(key) == "" {
		return nil, ErrMissingKey
	}
	if strings.ContainsAny(key, "\r\n") {
		return nil, fmt.Errorf("%w: key 含换行", ErrMissingKey)
	}
	if strings.TrimSpace(model) == "" {
		return nil, fmt.Errorf("%w: model 不能为空", ErrBadEndpoint)
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: %q", ErrBadEndpoint, endpoint)
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, fmt.Errorf("%w: http 只允许回环地址（%q）", ErrBadEndpoint, endpoint)
		}
	default:
		return nil, fmt.Errorf("%w: 协议必须是 https 或回环 http（%q）", ErrBadEndpoint, endpoint)
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if maxTokens <= 0 {
		maxTokens = 1024
	}
	return &Client{
		endpoint:  endpoint,
		model:     model,
		key:       key,
		http:      &http.Client{Timeout: timeout},
		maxTokens: maxTokens,
	}, nil
}

// EndpointHost 返回不含路径/凭据的 host，用于审计（绝不写完整 URL）。
func (c *Client) EndpointHost() string {
	u, err := url.Parse(c.endpoint)
	if err != nil {
		return ""
	}
	return u.Host
}

// Model 返回模型名（用于审计）。
func (c *Client) Model() string { return c.model }

type chatRequest struct {
	Model       string    `json:"model"`
	Messages    []Message `json:"messages"`
	MaxTokens   int       `json:"max_tokens,omitempty"`
	Temperature float64   `json:"temperature,omitempty"`
	Stream      bool      `json:"stream"`
}

type chatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage Usage `json:"usage"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

// Complete 发送一次 system+user 对话并返回首条 assistant 内容。
func (c *Client) Complete(ctx context.Context, system, user string) (Result, error) {
	return c.do(ctx, []Message{
		{Role: "system", Content: system},
		{Role: "user", Content: user},
	}, c.maxTokens)
}

// Probe 用一次最小请求验证连通性：单条 user“你好”、非流式、限制输出长度。
//
// 单独提供而不是让调用方拼 Complete，是为了保证"测试连接"永远只发一句问候、
// 不发日志、不落库、不带写操作。
func (c *Client) Probe(ctx context.Context) (Result, error) {
	const probeMaxTokens = 16
	return c.do(ctx, []Message{{Role: "user", Content: "你好"}}, probeMaxTokens)
}

// do 是 Complete/Probe 共用的单次请求实现。
func (c *Client) do(ctx context.Context, messages []Message, maxTokens int) (Result, error) {
	start := time.Now()
	if c == nil {
		return Result{}, fmt.Errorf("%w: 客户端未初始化", ErrMissingKey)
	}
	body, err := json.Marshal(chatRequest{
		Model:       c.model,
		Messages:    messages,
		MaxTokens:   maxTokens,
		Temperature: c.temperature,
		Stream:      false,
	})
	if err != nil {
		return Result{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.key)

	resp, err := c.http.Do(req)
	if err != nil {
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) ||
			(errors.As(err, &ne) && ne.Timeout()) {
			return Result{}, fmt.Errorf("%w: %v", ErrTimeout, err)
		}
		return Result{}, fmt.Errorf("模型请求失败: %w", err)
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxResponseBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return Result{}, fmt.Errorf("读取模型响应失败: %w", err)
	}
	if int64(len(raw)) > maxResponseBytes {
		return Result{}, ErrResponseSize
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Result{}, &HTTPError{StatusCode: resp.StatusCode, Body: string(raw)}
	}

	var cr chatResponse
	if err := json.Unmarshal(raw, &cr); err != nil {
		return Result{}, fmt.Errorf("模型响应不是合法 JSON: %w", err)
	}
	if cr.Error != nil && cr.Error.Message != "" {
		return Result{}, fmt.Errorf("模型返回错误: %s", cr.Error.Message)
	}
	if len(cr.Choices) == 0 {
		return Result{}, ErrEmptyReply
	}
	content := strings.TrimSpace(cr.Choices[0].Message.Content)
	if content == "" {
		return Result{}, ErrEmptyReply
	}
	model := strings.TrimSpace(cr.Model)
	if model == "" {
		model = c.model
	}
	return Result{
		Content:    content,
		Usage:      cr.Usage,
		Duration:   time.Since(start),
		StatusCode: resp.StatusCode,
		Model:      model,
	}, nil
}
