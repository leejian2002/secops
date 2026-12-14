package api

// AI 模型接入配置：Web 管理台表单 + 「测试连接」。
//
// 边界与其它运行期设置一致：
//   - 写接口只在 unix socket 上，且 SO_PEERCRED uid 在白名单内（server.auth）；
//   - 配置写入数据目录 runtime-settings.json（0600），绝不回写 config.json；
//   - key 只回尾号，审计只记协议 / base_url 主机名 / 模型，不记 key；
//   - 测试连接只发一次“你好”（非流式、限制 16 token），不落库、不写业务数据，
//     也不把 key 写进日志与审计。
//
// 测试连接是管理台已登录用户触发的主动探测，目标由表单里的 Base URL 决定；
// 这是功能本身，不是通用代理：只 POST {base}/chat/completions，且只把
// 状态码/耗时/模型名回给浏览器。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/llm"
)

type aiSettingsView struct {
	Enabled          bool     `json:"enabled"`
	Protocol         string   `json:"protocol"`
	BaseURL          string   `json:"base_url"`
	BaseURLDefault   string   `json:"base_url_default"`
	BaseURLEffective string   `json:"base_url_effective"`
	Endpoint         string   `json:"endpoint"`
	Models           []string `json:"models"`
	DefaultModel     string   `json:"default_model"`
	HasKey           bool     `json:"has_key"`
	KeyHint          string   `json:"key_hint"`
	KeySource        string   `json:"key_source"`
	KeySourceLabel   string   `json:"key_source_label"`
	TimeoutSeconds   int      `json:"timeout_seconds"`
	MaxTokens        int      `json:"max_tokens"`
	RuntimePath      string   `json:"runtime_path"`
}

func aiKeySourceLabel(src string) string {
	switch src {
	case "web":
		return "管理台保存"
	case "env":
		return "环境变量"
	case "file":
		return "key 文件"
	}
	return "未配置"
}

func (s *Server) aiSettingsView() aiSettingsView {
	v := aiSettingsView{
		Enabled:        s.Cfg.AI.Enabled,
		Protocol:       s.Cfg.AI.Protocol,
		BaseURL:        s.Cfg.AI.BaseURL,
		Models:         append([]string{}, s.Cfg.AI.Models...),
		DefaultModel:   s.Cfg.AI.Model,
		TimeoutSeconds: s.Cfg.AI.TimeoutSeconds,
		MaxTokens:      s.Cfg.AI.MaxTokens,
		RuntimePath:    config.RuntimeSettingsPath(s.Paths.StateDir),
	}
	if v.Protocol == "" {
		v.Protocol = config.AIProtocolOpenAI
	}
	v.BaseURLDefault = config.AIProtocolBase(v.Protocol)
	v.BaseURLEffective = v.BaseURL
	if v.BaseURLEffective == "" {
		v.BaseURLEffective = v.BaseURLDefault
	}
	v.Endpoint = s.Cfg.AI.Endpoint
	if v.Endpoint == "" {
		v.Endpoint = config.AIProtocolEndpoint(v.Protocol, v.BaseURLEffective, v.DefaultModel)
	}
	if v.Models == nil {
		v.Models = []string{}
	}
	if key, src, err := s.Cfg.AIKeySource(); err == nil && key != "" {
		v.HasKey = true
		v.KeyHint = config.MaskKey(key)
		v.KeySource = src
		v.KeySourceLabel = aiKeySourceLabel(src)
	}
	return v
}

type aiSettingsReq struct {
	Protocol     string   `json:"protocol"`
	BaseURL      string   `json:"base_url"`
	APIKey       string   `json:"api_key"`
	Models       []string `json:"models"`
	DefaultModel string   `json:"default_model"`
}

// aiFormValues 是表单校验/归一化后的值。
type aiFormValues struct {
	Protocol     string
	BaseURL      string
	Endpoint     string
	Models       []string
	DefaultModel string
	APIKey       string
}

func parseAIForm(req aiSettingsReq) (aiFormValues, error) {
	protocol, err := config.NormalizeAIProtocol(req.Protocol)
	if err != nil {
		return aiFormValues{}, err
	}
	base := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	if base == "" {
		base = config.AIProtocolBase(protocol)
	}
	if base == "" {
		return aiFormValues{}, fmt.Errorf("协议 custom 必须填写 Base URL（例如 https://api.example.com/v1）")
	}
	if err := config.ValidateAIBaseURL(base); err != nil {
		return aiFormValues{}, err
	}
	models, err := cleanAIModels(req.Models)
	if err != nil {
		return aiFormValues{}, err
	}
	def := strings.TrimSpace(req.DefaultModel)
	if def == "" && len(models) > 0 {
		def = models[0]
	}
	if def != "" {
		if err := config.ValidateAIModel(def); err != nil {
			return aiFormValues{}, err
		}
		if !containsModel(models, def) {
			return aiFormValues{}, fmt.Errorf("默认模型 %q 不在模型列表里", def)
		}
	}
	key := strings.TrimSpace(req.APIKey)
	if len(key) > 4096 {
		return aiFormValues{}, fmt.Errorf("API Key 过长（>4096）")
	}
	if strings.ContainsAny(key, "\r\n\x00") {
		return aiFormValues{}, fmt.Errorf("API Key 含换行或空字节")
	}
	return aiFormValues{
		Protocol:     protocol,
		BaseURL:      base,
		Endpoint:     config.AIProtocolEndpoint(protocol, base, def),
		Models:       models,
		DefaultModel: def,
		APIKey:       key,
	}, nil
}

func cleanAIModels(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		m := strings.TrimSpace(raw)
		if m == "" {
			continue
		}
		if err := config.ValidateAIModel(m); err != nil {
			return nil, err
		}
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	if len(out) > 32 {
		return nil, fmt.Errorf("模型列表过多（%d > 32）", len(out))
	}
	return out, nil
}

func containsModel(list []string, m string) bool {
	for _, v := range list {
		if v == m {
			return true
		}
	}
	return false
}

func aiURLHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func (s *Server) handleAISettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.aiSettingsView())
	case http.MethodPost:
		s.updateAISettings(w, r)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET/POST")
	}
}

func (s *Server) updateAISettings(w http.ResponseWriter, r *http.Request) {
	var req aiSettingsReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 128<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	f, err := parseAIForm(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Cfg.AI.Enabled && len(f.Models) == 0 {
		writeErr(w, http.StatusBadRequest, "AI 规则工厂已启用（ai.enabled=true），模型列表不能为空")
		return
	}

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	rt, err := config.LoadRuntimeSettings(s.Paths.StateDir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取运行期设置失败: "+err.Error())
		return
	}
	protocol, base, models, def := f.Protocol, f.BaseURL, f.Models, f.DefaultModel
	rt.AI.Protocol = &protocol
	rt.AI.BaseURL = &base
	rt.AI.Models = &models
	rt.AI.DefaultModel = &def
	keySaved := f.APIKey != ""
	if keySaved {
		rt.AI.Key = &f.APIKey
	}
	if err := rt.Save(s.Paths.StateDir); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存运行期设置失败: "+err.Error())
		return
	}

	s.Cfg.AI.Protocol = protocol
	s.Cfg.AI.BaseURL = base
	s.Cfg.AI.Endpoint = f.Endpoint
	s.Cfg.AI.Models = append([]string(nil), models...)
	s.Cfg.AI.Model = def
	if keySaved {
		s.Cfg.AI.KeyRuntime = f.APIKey
	}
	_, _, keyErr := s.Cfg.AIKeySource()
	hasKey := keyErr == nil

	s.Log.Append(audit.Entry{
		Actor: remoteActor(r), Action: "ai.settings.update", Target: "ai", Result: "ok",
		Detail: map[string]any{
			"protocol":      s.Cfg.AI.Protocol,
			"host":          aiURLHost(s.Cfg.AI.Endpoint),
			"models":        s.Cfg.AI.Models,
			"default_model": s.Cfg.AI.Model,
			"has_key":       hasKey,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": s.aiSettingsView()})
}

// aiTestResult 是“测试连接”的结构化结果；HTTP 状态码固定 200，
// 让前端能同时展示状态码、耗时与错误分类（校验类错误仍是 400）。
type aiTestResult struct {
	OK             bool   `json:"ok"`
	Status         int    `json:"status"`
	DurationMS     int64  `json:"duration_ms"`
	Protocol       string `json:"protocol,omitempty"`
	Model          string `json:"model,omitempty"`
	ModelRequested string `json:"model_requested"`
	EndpointHost   string `json:"endpoint_host"`
	EndpointPath   string `json:"endpoint_path,omitempty"`
	ErrorKind      string `json:"error_kind,omitempty"`
	Error          string `json:"error,omitempty"`
	// EmptyContent 表示上游通了但正文为空（推理模型在小输出上限下只回 reasoning）。
	EmptyContent bool `json:"empty_content,omitempty"`
}

func (s *Server) handleAITest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req aiSettingsReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 128<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	f, err := parseAIForm(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(f.Models) == 0 {
		writeErr(w, http.StatusBadRequest, "请先填写模型列表，再测试连接")
		return
	}

	key := f.APIKey
	if key == "" {
		k, _, err := s.Cfg.AIKeySource()
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		key = k
	}
	timeout := time.Duration(s.Cfg.AI.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	// 测试只需要确认“通/不通”，不等待完整生成：最多等 20 秒。
	if timeout > 20*time.Second {
		timeout = 20 * time.Second
	}
	client, err := llm.NewClient(llm.Options{
		Protocol: f.Protocol, BaseURL: f.BaseURL, Endpoint: f.Endpoint,
		Model: f.DefaultModel, Key: key, Timeout: timeout, MaxTokens: 16,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	res, probeErr := client.Probe(ctx)
	elapsed := time.Since(start)

	out := aiTestResult{
		Protocol:       f.Protocol,
		ModelRequested: f.DefaultModel,
		EndpointHost:   aiURLHost(f.Endpoint),
		EndpointPath:   client.EndpointPath(),
		DurationMS:     elapsed.Milliseconds(),
	}
	if probeErr != nil {
		out.ErrorKind, out.Error, out.Status = classifyAIError(probeErr, timeout, f.Protocol)
	} else {
		out.OK = true
		out.Status = res.StatusCode
		out.DurationMS = res.Duration.Milliseconds()
		out.Model = res.Model
		out.EmptyContent = res.EmptyContent
	}

	result := "ok"
	if !out.OK {
		result = "error"
	}
	s.Log.Append(audit.Entry{
		Actor: remoteActor(r), Action: "ai.test", Target: f.Protocol, Result: result,
		Detail: map[string]any{
			"protocol": f.Protocol, "host": out.EndpointHost, "path": out.EndpointPath,
			"model":  f.DefaultModel,
			"status": out.Status, "duration_ms": out.DurationMS, "error_kind": out.ErrorKind,
		},
	})
	writeJSON(w, http.StatusOK, out)
}

// classifyAIError 把上游/网络错误翻译成可操作的中文提示。
// 返回值：错误分类、给浏览器看的说明、HTTP 状态码（无响应时为 0）。
func classifyAIError(err error, timeout time.Duration, protocol string) (kind, msg string, status int) {
	var he *llm.HTTPError
	if errors.As(err, &he) {
		status = he.StatusCode
		switch he.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return "auth", fmt.Sprintf("上游拒绝访问（HTTP %d）：API Key 无效、已过期，或没有该模型/接口的权限", he.StatusCode), status
		case http.StatusNotFound:
			return "base_url", "上游返回 404：" + ai404Hint(protocol), status
		case http.StatusTooManyRequests:
			return "rate_limit", "上游限流（HTTP 429）：额度用尽或请求过快，稍后再试", status
		default:
			body := strings.TrimSpace(he.Body)
			if body == "" {
				body = "（空响应体）"
			}
			return "http", fmt.Sprintf("上游返回 HTTP %d：%s", he.StatusCode, truncateStr(body, 200)), status
		}
	}
	if errors.Is(err, llm.ErrTimeout) {
		return "timeout", fmt.Sprintf("请求超时（%.0f 秒）：上游未响应，检查网络/代理或调大 ai.timeout_seconds", timeout.Seconds()), 0
	}
	if errors.Is(err, llm.ErrBadEndpoint) {
		return "base_url", "Base URL 非法：" + err.Error(), 0
	}
	if errors.Is(err, llm.ErrMissingKey) {
		return "key", "缺少可用的 API Key：" + err.Error(), 0
	}
	if errors.Is(err, llm.ErrEmptyReply) {
		return "response", "已连通，但上游返回空内容：检查模型名是否正确、账号是否已开通该模型", 0
	}
	return "network", "连接失败：" + truncateStr(err.Error(), 200) + "（检查网络/DNS/代理与 Base URL 主机）", 0
}

// ai404Hint 按协议说明"Base URL 该填到哪一层"，404 最常见的原因就是填错层。
func ai404Hint(protocol string) string {
	switch protocol {
	case config.AIProtocolResponses:
		return "Base URL 应填到 /v1（程序自动拼 /responses）；也可能是该账号或兼容服务没开放 Responses 接口"
	case config.AIProtocolAnthropic:
		return "Base URL 应填到 /v1（程序自动拼 /messages），例如 https://api.anthropic.com/v1"
	case config.AIProtocolGemini:
		return "Base URL 应填到 /v1beta（程序自动拼 /models/<模型>:generateContent），并确认模型名在该账号下存在"
	default:
		return "Base URL 路径可能不对。星火需要以 /v2 结尾、OpenAI 兼容服务通常是 /v1，" +
			"程序会自动拼 /chat/completions；不要直接填完整的 /chat/completions 之外的其它路径"
	}
}
