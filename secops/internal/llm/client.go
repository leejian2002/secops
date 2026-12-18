// Package llm 提供规则工厂所需的最小模型客户端，支持四种真实协议：
//
//   - openai            OpenAI Chat Completions（兼容 spark / custom 等 OpenAI 风格服务）
//   - openai-responses  OpenAI Responses（/responses，input/output）
//   - anthropic         Anthropic Messages（x-api-key + anthropic-version，system 单独字段）
//   - gemini            Gemini 原生 generateContent（contents + systemInstruction）
//
// 只实现非流式单轮消息，不引入第三方 SDK（项目约束：纯 Go、可离线交叉编译）。
//
// 安全约束：
//   - key 只通过构造参数传入（来源由 config.AIKeySource 解析），不会出现在错误信息里；
//     Gemini 的 ?key= 只加在请求 URL 上，日志/审计里只出现 host 与 path；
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

// Protocol 是上游协议。取值与 config.AIProtocol* 对齐（llm 不 import config，避免循环依赖）。
type Protocol string

const (
	ProtocolChat      Protocol = "openai"
	ProtocolResponses Protocol = "openai-responses"
	ProtocolAnthropic Protocol = "anthropic"
	ProtocolGemini    Protocol = "gemini"
)

// anthropicVersion 是 Anthropic 要求的版本头。
const anthropicVersion = "2023-06-01"

// NormalizeProtocol 把外部字符串归一化到四种协议；空值按 Chat Completions 处理。
// spark / custom 是历史值，仍按 Chat Completions 兼容格式发送。
func NormalizeProtocol(p string) (Protocol, error) {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "", "openai", "spark", "custom":
		return ProtocolChat, nil
	case "openai-responses":
		return ProtocolResponses, nil
	case "anthropic":
		return ProtocolAnthropic, nil
	case "gemini":
		return ProtocolGemini, nil
	}
	return "", fmt.Errorf("%w: 不支持的协议 %q（openai|openai-responses|anthropic|gemini）", ErrBadEndpoint, p)
}

// Message 是一条对话消息。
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
	// EmptyContent 只有 Probe 会置位：上游通了、返回结构合法，但正文为空。
	// 典型是推理模型（如 spark-x2.6）在很小的 max_tokens 下把额度全用在 reasoning_content 上。
	EmptyContent bool
	// Truncated 标记输出因 max_tokens 不足被截断（finish_reason=length/MAX_TOKENS）。
	// 此时正文可能不完整，调用方（规则工厂）可据此提示增大 max_tokens。
	Truncated bool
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

// Options 构造一个客户端。BaseURL 是各协议文档里的"根地址"，
// 真实请求路径由协议决定（见 Endpoint）。
type Options struct {
	Protocol string
	// BaseURL 是服务根地址（不含 /chat/completions、/responses、/messages 等）。
	BaseURL string
	// Endpoint 是完整调用地址，只对 Chat 兼容族生效（保留旧配置里自定义路径的能力）；
	// 其余协议一律由 BaseURL + 模型推导，避免交叉污染。
	Endpoint string
	Model    string
	Key      string
	Timeout  time.Duration
	// MaxTokens 是默认输出上限（Rules 工厂用它限制草案长度）。
	MaxTokens int
}

// Client 是一个模型客户端；零值不可用，必须经 New/NewClient 构造。
type Client struct {
	protocol    Protocol
	endpoint    string
	model       string
	key         string
	http        *http.Client
	maxTokens   int
	temperature float64
}

// NewClient 校验 base/model/key 并按协议推导真实调用地址。
func NewClient(o Options) (*Client, error) {
	if strings.TrimSpace(o.Key) == "" {
		return nil, ErrMissingKey
	}
	if strings.ContainsAny(o.Key, "\r\n") {
		return nil, fmt.Errorf("%w: key 含换行", ErrMissingKey)
	}
	if strings.TrimSpace(o.Model) == "" {
		return nil, fmt.Errorf("%w: model 不能为空", ErrBadEndpoint)
	}
	proto, err := NormalizeProtocol(o.Protocol)
	if err != nil {
		return nil, err
	}
	endpoint := strings.TrimSpace(o.Endpoint)
	if proto != ProtocolChat || endpoint == "" {
		endpoint, err = BuildEndpoint(proto, o.BaseURL, o.Model)
		if err != nil {
			return nil, err
		}
	}
	if err := validateEndpointURL(endpoint); err != nil {
		return nil, err
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	maxTokens := o.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 1024
	}
	return &Client{
		protocol:  proto,
		endpoint:  endpoint,
		model:     strings.TrimSpace(o.Model),
		key:       o.Key,
		http:      &http.Client{Timeout: timeout},
		maxTokens: maxTokens,
	}, nil
}

// New 是 Chat Completions 的历史构造方式：直接给完整地址。
func New(endpoint, model, key string, timeout time.Duration, maxTokens int) (*Client, error) {
	return NewClient(Options{
		Protocol: "openai", Endpoint: endpoint, Model: model, Key: key,
		Timeout: timeout, MaxTokens: maxTokens,
	})
}

// BuildEndpoint 按协议把 Base URL 拼成真实调用地址。
//
// 各协议"Base URL 填到哪一层"不同，这里与 config.AIProtocolEndpoint 保持同一口径：
//   - Chat 兼容：Base + /chat/completions
//   - Responses：Base + /responses
//   - Anthropic：Base + /messages
//   - Gemini：Base + /models/{model}:generateContent
func BuildEndpoint(proto Protocol, base, model string) (string, error) {
	b := strings.TrimRight(strings.TrimSpace(base), "/")
	if b == "" {
		return "", fmt.Errorf("%w: Base URL 不能为空", ErrBadEndpoint)
	}
	lower := strings.ToLower(b)
	switch proto {
	case ProtocolChat:
		if strings.HasSuffix(lower, "/chat/completions") {
			return b, nil
		}
		return b + "/chat/completions", nil
	case ProtocolResponses:
		if strings.HasSuffix(lower, "/responses") {
			return b, nil
		}
		return b + "/responses", nil
	case ProtocolAnthropic:
		if strings.HasSuffix(lower, "/messages") {
			return b, nil
		}
		return b + "/messages", nil
	case ProtocolGemini:
		if strings.Contains(lower, ":generatecontent") {
			return b, nil
		}
		m := strings.TrimPrefix(strings.TrimSpace(model), "models/")
		if m == "" {
			return "", fmt.Errorf("%w: Gemini 必须在路径里带模型名", ErrBadEndpoint)
		}
		return b + "/models/" + m + ":generateContent", nil
	}
	return "", fmt.Errorf("%w: 不支持的协议 %q", ErrBadEndpoint, proto)
}

// validateEndpointURL 允许 https，或指向回环地址的 http（仅用于本地桩服务/单测）。
func validateEndpointURL(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%w: %q", ErrBadEndpoint, endpoint)
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("%w: http 只允许回环地址（%q）", ErrBadEndpoint, endpoint)
		}
	default:
		return fmt.Errorf("%w: 协议必须是 https 或回环 http（%q）", ErrBadEndpoint, endpoint)
	}
	return nil
}

// EndpointHost 返回不含路径/凭据的 host，用于审计（绝不写完整 URL）。
func (c *Client) EndpointHost() string {
	u, err := url.Parse(c.endpoint)
	if err != nil {
		return ""
	}
	return u.Host
}

// EndpointPath 返回请求路径（不含查询串），用于管理台展示"实际请求打到哪"。
func (c *Client) EndpointPath() string {
	u, err := url.Parse(c.endpoint)
	if err != nil {
		return ""
	}
	return u.Path
}

// Protocol 返回归一化后的协议名（用于审计）。
func (c *Client) Protocol() string { return string(c.protocol) }

// Model 返回模型名（用于审计）。
func (c *Client) Model() string { return c.model }

// Complete 发送一次 system+user 对话并返回首条 assistant 内容。
func (c *Client) Complete(ctx context.Context, system, user string) (Result, error) {
	return c.do(ctx, system, user, c.maxTokens, false)
}

// Probe 用一次最小请求验证连通性：单条 user“你好”、非流式、限制输出长度。
//
// 单独提供而不是让调用方拼 Complete，是为了保证"测试连接"永远只发一句问候、
// 不发日志、不落库、不带写操作。
//
// 推理模型（如 spark-x2.6）在很小的输出上限下会把额度全部花在 reasoning_content 上、
// 正文为空。这种"通了但没正文"不应算失败，所以 Probe 允许空正文，用 EmptyContent 标记；
// 真正的规则生成（Complete）仍要求非空正文。
func (c *Client) Probe(ctx context.Context) (Result, error) {
	const probeMaxTokens = 64
	return c.do(ctx, "", "你好", probeMaxTokens, true)
}

// requestEnvelope 是构造好的请求。
type requestEnvelope struct {
	url     string
	body    any
	headers map[string]string
}

// do 是 Complete/Probe 共用的单次请求实现。
func (c *Client) do(ctx context.Context, system, user string, maxTokens int, allowEmpty bool) (Result, error) {
	start := time.Now()
	if c == nil {
		return Result{}, fmt.Errorf("%w: 客户端未初始化", ErrMissingKey)
	}
	env, err := c.buildRequest(system, user, maxTokens)
	if err != nil {
		return Result{}, err
	}
	body, err := json.Marshal(env.body)
	if err != nil {
		return Result{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, env.url, bytes.NewReader(body))
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range env.headers {
		req.Header.Set(k, v)
	}
	// Gemini 的鉴权走 ?key=；只有发请求时才拼上，避免 key 出现在错误信息/审计里。
	if c.protocol == ProtocolGemini {
		q := req.URL.Query()
		q.Set("key", c.key)
		req.URL.RawQuery = q.Encode()
	}

	resp, err := c.http.Do(req)
	if err != nil {
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) ||
			(errors.As(err, &ne) && ne.Timeout()) {
			return Result{}, fmt.Errorf("%w: %v", ErrTimeout, err)
		}
		// 不把 URL 回显到错误里：Gemini 的 URL 带 ?key=。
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

	content, usage, model, finishReason, perr := parseReply(c.protocol, raw)
	if perr != nil {
		if allowEmpty && errors.Is(perr, ErrEmptyReply) {
			// 连通性已确认：上游 2xx、响应结构可解析，只是没有正文（推理模型吃掉了输出额度）。
			if strings.TrimSpace(model) == "" {
				model = c.model
			}
			return Result{
				Usage: usage, Duration: time.Since(start), StatusCode: resp.StatusCode,
				Model: strings.TrimSpace(model), EmptyContent: true,
			}, nil
		}
		return Result{}, perr
	}
	content = strings.TrimSpace(content)
	if strings.TrimSpace(model) == "" {
		model = c.model
	}
	res := Result{
		Content:    content,
		Usage:      usage,
		Duration:   time.Since(start),
		StatusCode: resp.StatusCode,
		Model:      strings.TrimSpace(model),
		Truncated:  isTruncationReason(finishReason),
	}
	if content == "" {
		if allowEmpty {
			res.EmptyContent = true
			return res, nil
		}
		return Result{}, ErrEmptyReply
	}
	return res, nil
}

// ---------- 请求构造 ----------

func (c *Client) buildRequest(system, user string, maxTokens int) (requestEnvelope, error) {
	switch c.protocol {
	case ProtocolChat:
		return c.buildChat(system, user, maxTokens), nil
	case ProtocolResponses:
		return c.buildResponses(system, user, maxTokens), nil
	case ProtocolAnthropic:
		return c.buildAnthropic(system, user, maxTokens), nil
	case ProtocolGemini:
		return c.buildGemini(system, user, maxTokens), nil
	}
	return requestEnvelope{}, fmt.Errorf("%w: 不支持的协议 %q", ErrBadEndpoint, c.protocol)
}

type chatThinking struct {
	Type string `json:"type"`
}

type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []Message     `json:"messages"`
	MaxTokens   int           `json:"max_tokens,omitempty"`
	Temperature float64       `json:"temperature,omitempty"`
	Stream      bool          `json:"stream"`
	Thinking    *chatThinking `json:"thinking,omitempty"`
}

func (c *Client) buildChat(system, user string, maxTokens int) requestEnvelope {
	msgs := make([]Message, 0, 2)
	if strings.TrimSpace(system) != "" {
		msgs = append(msgs, Message{Role: "system", Content: system})
	}
	msgs = append(msgs, Message{Role: "user", Content: user})
	req := chatRequest{Model: c.model, Messages: msgs, MaxTokens: maxTokens, Temperature: c.temperature, Stream: false}
	// 星火 x 系列是推理模型：默认把输出额度花在 reasoning_content 上，
	// 长 prompt 下常常正文为空（finish_reason=length）。规则生成必须拿到 JSON 正文，
	// 因此对该系列显式关闭 thinking；其他 OpenAI 兼容模型不受影响。
	if strings.HasPrefix(strings.ToLower(c.model), "spark-") {
		req.Thinking = &chatThinking{Type: "disabled"}
	}
	return requestEnvelope{
		url:  c.endpoint,
		body: req,
		headers: map[string]string{
			"Authorization": "Bearer " + c.key,
		},
	}
}

// Responses API：input 是消息数组，内容用 input_text；输出是 output[].content[].output_text。
type responsesRequest struct {
	Model           string           `json:"model"`
	Input           []responsesInput `json:"input"`
	MaxOutputTokens int              `json:"max_output_tokens,omitempty"`
	Temperature     float64          `json:"temperature,omitempty"`
	Stream          bool             `json:"stream"`
}

type responsesInput struct {
	Role    string             `json:"role"`
	Content []responsesContent `json:"content"`
}

type responsesContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func (c *Client) buildResponses(system, user string, maxTokens int) requestEnvelope {
	in := make([]responsesInput, 0, 2)
	if strings.TrimSpace(system) != "" {
		in = append(in, responsesInput{
			Role:    "system",
			Content: []responsesContent{{Type: "input_text", Text: system}},
		})
	}
	in = append(in, responsesInput{
		Role:    "user",
		Content: []responsesContent{{Type: "input_text", Text: user}},
	})
	return requestEnvelope{
		url: c.endpoint,
		body: responsesRequest{
			Model: c.model, Input: in, MaxOutputTokens: maxTokens,
			Temperature: c.temperature, Stream: false,
		},
		headers: map[string]string{
			"Authorization": "Bearer " + c.key,
		},
	}
}

// Anthropic Messages：system 是顶层字段，messages 里只有 user/assistant，
// 鉴权是 x-api-key + anthropic-version（不是 Bearer）。
type anthropicRequest struct {
	Model       string    `json:"model"`
	MaxTokens   int       `json:"max_tokens"`
	System      string    `json:"system,omitempty"`
	Messages    []Message `json:"messages"`
	Temperature float64   `json:"temperature,omitempty"`
	Stream      bool      `json:"stream"`
}

func (c *Client) buildAnthropic(system, user string, maxTokens int) requestEnvelope {
	return requestEnvelope{
		url: c.endpoint,
		body: anthropicRequest{
			Model: c.model, MaxTokens: maxTokens, System: system,
			Messages:    []Message{{Role: "user", Content: user}},
			Temperature: c.temperature, Stream: false,
		},
		headers: map[string]string{
			"x-api-key":         c.key,
			"anthropic-version": anthropicVersion,
		},
	}
}

// Gemini generateContent：contents[] + systemInstruction，鉴权走 ?key=。
type geminiRequest struct {
	Contents          []geminiContent  `json:"contents"`
	SystemInstruction *geminiContent   `json:"systemInstruction,omitempty"`
	GenerationConfig  *geminiGenConfig `json:"generationConfig,omitempty"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text string `json:"text"`
}

type geminiGenConfig struct {
	MaxOutputTokens int     `json:"maxOutputTokens,omitempty"`
	Temperature     float64 `json:"temperature,omitempty"`
}

func (c *Client) buildGemini(system, user string, maxTokens int) requestEnvelope {
	req := geminiRequest{
		Contents: []geminiContent{{Role: "user", Parts: []geminiPart{{Text: user}}}},
		GenerationConfig: &geminiGenConfig{
			MaxOutputTokens: maxTokens, Temperature: c.temperature,
		},
	}
	if strings.TrimSpace(system) != "" {
		req.SystemInstruction = &geminiContent{Parts: []geminiPart{{Text: system}}}
	}
	return requestEnvelope{url: c.endpoint, body: req}
}

// ---------- 响应解析 ----------

// parseReply 按协议解析响应，返回正文、usage、模型名、finish_reason。
func parseReply(proto Protocol, raw []byte) (string, Usage, string, string, error) {
	switch proto {
	case ProtocolChat:
		return parseChatReply(raw)
	case ProtocolResponses:
		return parseResponsesReply(raw)
	case ProtocolAnthropic:
		return parseAnthropicReply(raw)
	case ProtocolGemini:
		return parseGeminiReply(raw)
	}
	return "", Usage{}, "", "", fmt.Errorf("%w: 不支持的协议 %q", ErrBadEndpoint, proto)
}

// isTruncationReason 判断 finish_reason 是否表示输出因 max_tokens 不足被截断。
// 各协议的截断标识不同：Chat=length，Gemini=MAX_TOKENS，Anthropic=max_tokens。
func isTruncationReason(reason string) bool {
	switch reason {
	case "length", "MAX_TOKENS", "max_tokens":
		return true
	}
	return false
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

func parseChatReply(raw []byte) (string, Usage, string, string, error) {
	var cr chatResponse
	if err := json.Unmarshal(raw, &cr); err != nil {
		return "", Usage{}, "", "", fmt.Errorf("模型响应不是合法 JSON: %w", err)
	}
	if cr.Error != nil && cr.Error.Message != "" {
		return "", Usage{}, "", "", fmt.Errorf("模型返回错误: %s", cr.Error.Message)
	}
	if len(cr.Choices) == 0 {
		return "", Usage{}, "", "", ErrEmptyReply
	}
	return cr.Choices[0].Message.Content, cr.Usage, cr.Model, cr.Choices[0].FinishReason, nil
}

type responsesResponse struct {
	Model  string `json:"model"`
	Output []struct {
		Type    string `json:"type"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"output"`
	Usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
		TotalTokens  int `json:"total_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

func parseResponsesReply(raw []byte) (string, Usage, string, string, error) {
	var rr responsesResponse
	if err := json.Unmarshal(raw, &rr); err != nil {
		return "", Usage{}, "", "", fmt.Errorf("模型响应不是合法 JSON: %w", err)
	}
	if rr.Error != nil && rr.Error.Message != "" {
		return "", Usage{}, "", "", fmt.Errorf("模型返回错误: %s", rr.Error.Message)
	}
	var b strings.Builder
	for _, out := range rr.Output {
		for _, c := range out.Content {
			if c.Text != "" && (c.Type == "output_text" || c.Type == "") {
				b.WriteString(c.Text)
			}
		}
	}
	if b.Len() == 0 {
		return "", Usage{}, "", "", ErrEmptyReply
	}
	return b.String(), Usage{
		PromptTokens:     rr.Usage.InputTokens,
		CompletionTokens: rr.Usage.OutputTokens,
		TotalTokens:      rr.Usage.TotalTokens,
	}, rr.Model, "", nil
}

type anthropicResponse struct {
	Model      string `json:"model"`
	Type       string `json:"type"`
	StopReason string `json:"stop_reason"`
	Content    []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
	Error *struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
}

func parseAnthropicReply(raw []byte) (string, Usage, string, string, error) {
	var ar anthropicResponse
	if err := json.Unmarshal(raw, &ar); err != nil {
		return "", Usage{}, "", "", fmt.Errorf("模型响应不是合法 JSON: %w", err)
	}
	if ar.Error != nil && ar.Error.Message != "" {
		return "", Usage{}, "", "", fmt.Errorf("模型返回错误: %s", ar.Error.Message)
	}
	var b strings.Builder
	for _, c := range ar.Content {
		if c.Type == "text" || c.Type == "" {
			b.WriteString(c.Text)
		}
	}
	if b.Len() == 0 {
		return "", Usage{}, "", "", ErrEmptyReply
	}
	return b.String(), Usage{
		PromptTokens:     ar.Usage.InputTokens,
		CompletionTokens: ar.Usage.OutputTokens,
		TotalTokens:      ar.Usage.InputTokens + ar.Usage.OutputTokens,
	}, ar.Model, ar.StopReason, nil
}

type geminiResponse struct {
	Candidates []struct {
		Content      geminiContent `json:"content"`
		FinishReason string        `json:"finishReason"`
	} `json:"candidates"`
	UsageMetadata struct {
		PromptTokenCount     int `json:"promptTokenCount"`
		CandidatesTokenCount int `json:"candidatesTokenCount"`
		TotalTokenCount      int `json:"totalTokenCount"`
	} `json:"usageMetadata"`
	ModelVersion string `json:"modelVersion"`
	Error        *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
	} `json:"error"`
}

func parseGeminiReply(raw []byte) (string, Usage, string, string, error) {
	var gr geminiResponse
	if err := json.Unmarshal(raw, &gr); err != nil {
		return "", Usage{}, "", "", fmt.Errorf("模型响应不是合法 JSON: %w", err)
	}
	if gr.Error != nil && gr.Error.Message != "" {
		return "", Usage{}, "", "", fmt.Errorf("模型返回错误: %s", gr.Error.Message)
	}
	var b strings.Builder
	finishReason := ""
	for _, cand := range gr.Candidates {
		if cand.FinishReason != "" {
			finishReason = cand.FinishReason
		}
		for _, p := range cand.Content.Parts {
			b.WriteString(p.Text)
		}
	}
	if b.Len() == 0 {
		return "", Usage{}, "", "", ErrEmptyReply
	}
	return b.String(), Usage{
		PromptTokens:     gr.UsageMetadata.PromptTokenCount,
		CompletionTokens: gr.UsageMetadata.CandidatesTokenCount,
		TotalTokens:      gr.UsageMetadata.TotalTokenCount,
	}, gr.ModelVersion, finishReason, nil
}
