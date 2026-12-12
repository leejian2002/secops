// webhook.go 负责把一条通知组装成"目标平台认得的 JSON"。
//
// 背景：群机器人（企业微信 / 钉钉 / 飞书 / Slack）都不接受任意 JSON，而是要求
// 固定的字段结构；发错了 HTTP 仍是 200，只在响应体的 errcode 里报错。所以：
//  1. 请求体按所选格式组装，正文带事件标题与摘要；
//  2. 钉钉关键词校验要求正文包含关键词（默认 secops），缺了就补在最前面；
//  3. 钉钉加签模式在 URL 上追加 timestamp + sign（HMAC-SHA256，密钥只落 0600 文件）；
//  4. 2xx 之后还要解析平台 errcode，不能把"平台拒收"当成功。

package report

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// 支持的 webhook 格式。
const (
	WebhookGeneric  = "generic"  // 通用 JSON（自建端点，沿用 secops 自己的结构）
	WebhookWeCom    = "wecom"    // 企业微信群机器人
	WebhookDingTalk = "dingtalk" // 钉钉群机器人（关键词 / 加签）
	WebhookFeishu   = "feishu"   // 飞书自定义机器人
	WebhookSlack    = "slack"    // Slack Incoming Webhook
)

// DefaultWebhookKeyword 是钉钉关键词的默认值：报告标题本来就带 secops，天然能命中。
const DefaultWebhookKeyword = "secops"

// WebhookFormats 返回可选格式，供界面/文档遍历。
func WebhookFormats() []string {
	return []string{WebhookGeneric, WebhookWeCom, WebhookDingTalk, WebhookFeishu, WebhookSlack}
}

// WebhookFormatLabel 给出中文名，用于提示与审计。
func WebhookFormatLabel(f string) string {
	switch f {
	case WebhookWeCom:
		return "企业微信群机器人"
	case WebhookDingTalk:
		return "钉钉群机器人"
	case WebhookFeishu:
		return "飞书自定义机器人"
	case WebhookSlack:
		return "Slack Incoming Webhook"
	default:
		return "通用 JSON"
	}
}

// NormalizeWebhookFormat 校验并归一格式；留空 = 通用。
func NormalizeWebhookFormat(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return WebhookGeneric, nil
	}
	for _, f := range WebhookFormats() {
		if s == f {
			return s, nil
		}
	}
	return "", fmt.Errorf("未知 webhook 格式 %q（可选 generic|wecom|dingtalk|feishu|slack）", s)
}

// WebhookMessage 是一条待发送的通知。
type WebhookMessage struct {
	Kind     string
	Window   *Window
	Subject  string
	Markdown string
	SentAt   time.Time
	// Test 为 true 时载荷带 test 标记，让接收方知道这不是真实告警/报告。
	Test bool
}

// BuildWebhookBody 按目标平台组装请求体。
//
// keyword 只对钉钉生效：钉钉开启"关键词"安全设置时，正文不含关键词会被拒收。
func BuildWebhookBody(format, keyword string, m WebhookMessage) ([]byte, error) {
	f, err := NormalizeWebhookFormat(format)
	if err != nil {
		return nil, err
	}
	text := webhookText(f, keyword, m)
	switch f {
	case WebhookWeCom, WebhookDingTalk:
		return json.Marshal(map[string]any{
			"msgtype": "text",
			"text":    map[string]string{"content": text},
		})
	case WebhookFeishu:
		return json.Marshal(map[string]any{
			"msg_type": "text",
			"content":  map[string]string{"text": text},
		})
	case WebhookSlack:
		return json.Marshal(map[string]string{"text": text})
	default:
		return json.Marshal(struct {
			Kind     string    `json:"kind"`
			Window   *Window   `json:"window,omitempty"`
			Subject  string    `json:"subject"`
			Markdown string    `json:"markdown"`
			SentAt   time.Time `json:"sent_at"`
			Test     bool      `json:"test,omitempty"`
		}{
			Kind: m.Kind, Window: m.Window, Subject: SanitizeHeader(m.Subject),
			Markdown: m.Markdown, SentAt: m.SentAt, Test: m.Test,
		})
	}
}

// webhookText 生成纯文本正文：标题 + 摘要，钉钉补关键词。
func webhookText(format, keyword string, m WebhookMessage) string {
	title := SanitizeHeader(m.Subject)
	if title == "" {
		title = "secops 通知"
	}
	if m.Test {
		title = "[测试] " + title
	}
	body := title
	if excerpt := markdownExcerpt(m.Markdown); excerpt != "" {
		body += "\n\n" + excerpt
	}
	if format == WebhookDingTalk {
		kw := strings.TrimSpace(keyword)
		if kw == "" {
			kw = DefaultWebhookKeyword
		}
		// 关键词校验区分大小写；补在正文最前面最稳，不改变原有内容。
		if !strings.Contains(body, kw) {
			body = kw + "\n" + body
		}
	}
	// 企业微信 text 上限 2048 字节；中文一个字 3 字节，按 600 字截断留余量。
	limit := 1800
	if format == WebhookWeCom {
		limit = 600
	}
	return truncateRunes(body, limit)
}

// markdownExcerpt 取报告前几行做摘要：去掉表格分隔行（群机器人不渲染表格），
// 最多 20 行，避免把整份报告塞进一条消息。
func markdownExcerpt(md string) string {
	md = strings.TrimSpace(md)
	if md == "" {
		return ""
	}
	var out []string
	for _, ln := range strings.Split(md, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "---") {
			continue
		}
		if strings.HasPrefix(ln, "|") && strings.Contains(ln, "---") {
			continue
		}
		ln = strings.TrimLeft(ln, "# ")
		out = append(out, ln)
		if len(out) >= 20 {
			out = append(out, "…")
			break
		}
	}
	return strings.Join(out, "\n")
}

func truncateRunes(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit]) + "…（已截断）"
}

// DingTalkSignedURL 给钉钉加签模式补上 timestamp 与 sign。
//
// 算法：sign = base64(HMAC-SHA256(secret, timestamp+"\n"+secret))，timestamp 为毫秒。
// secret 为空时原样返回（关键词模式不需要）。
func DingTalkSignedURL(raw, secret string, ts time.Time) (string, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return raw, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw, fmt.Errorf("webhook URL 非法: %w", err)
	}
	millis := strconv.FormatInt(ts.UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(millis + "\n" + secret))
	sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	q := u.Query()
	q.Set("timestamp", millis)
	q.Set("sign", sign)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// SuggestWebhookFormat 按 URL 域名猜目标平台；猜不出返回空串。
//
// 只做提示与预选，不强制：用户可能用反代域名转发到群机器人，最终以手选格式为准。
func SuggestWebhookFormat(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "qyapi.weixin.qq.com":
		return WebhookWeCom
	case "oapi.dingtalk.com":
		return WebhookDingTalk
	case "open.feishu.cn", "open.larksuite.com":
		return WebhookFeishu
	case "hooks.slack.com":
		return WebhookSlack
	}
	return ""
}

// WebhookAPIError 解析平台响应里的业务错误码（HTTP 200 也可能被拒收）。
//
//	errCode 字段：企业微信/钉钉 {"errcode":310000,"errmsg":"..."}
//	飞书：{"code":19021,"msg":"..."} 或旧版 {"StatusCode":...,"StatusMessage":...}
//	通用端点：errcode/errno/code 非 0、ok/success=false、error 非空都算拒收；
//	结构里没有任何错误字段（或响应不是 JSON）时才认为成功。
func WebhookAPIError(format string, body []byte) string {
	switch format {
	case WebhookWeCom, WebhookDingTalk:
		var r struct {
			Errcode int    `json:"errcode"`
			Errmsg  string `json:"errmsg"`
		}
		if json.Unmarshal(body, &r) == nil {
			if r.Errcode != 0 {
				return fmt.Sprintf("errcode=%d %s", r.Errcode, strings.TrimSpace(r.Errmsg))
			}
			return ""
		}
	case WebhookFeishu:
		var r struct {
			Code          int    `json:"code"`
			Msg           string `json:"msg"`
			StatusCode    int    `json:"StatusCode"`
			StatusMessage string `json:"StatusMessage"`
		}
		if json.Unmarshal(body, &r) == nil {
			if r.Code != 0 {
				return fmt.Sprintf("code=%d %s", r.Code, strings.TrimSpace(r.Msg))
			}
			if r.StatusCode != 0 {
				return fmt.Sprintf("StatusCode=%d %s", r.StatusCode, strings.TrimSpace(r.StatusMessage))
			}
			return ""
		}
	}
	return genericWebhookError(body)
}

// genericWebhookError 兼容自建端点的常见返回约定。
//
// 没有这些字段时返回空串：宁可相信 HTTP 2xx，也不把正常响应误判成失败。
func genericWebhookError(body []byte) string {
	var m map[string]any
	if len(body) == 0 || json.Unmarshal(body, &m) != nil || len(m) == 0 {
		return ""
	}
	detail := ""
	for _, k := range []string{"errmsg", "message", "msg", "error"} {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			detail = " " + strings.TrimSpace(s)
			break
		}
	}
	for _, k := range []string{"errcode", "errno", "code"} {
		v, ok := m[k]
		if !ok || webhookZero(v) {
			continue
		}
		return fmt.Sprintf("%s=%v%s", k, v, detail)
	}
	for _, k := range []string{"ok", "success"} {
		if b, ok := m[k].(bool); ok && !b {
			return fmt.Sprintf("%s=false%s", k, detail)
		}
	}
	if e, ok := m["error"]; ok && e != nil {
		switch e.(type) {
		case map[string]any, []any:
			return fmt.Sprintf("error=%v", e)
		}
	}
	return ""
}

// webhookZero 判断错误码字段是否为 0（数字或数字字符串）；非数字字符串按"未设置"处理。
func webhookZero(v any) bool {
	switch t := v.(type) {
	case float64:
		return t == 0
	case json.Number:
		f, err := t.Float64()
		return err == nil && f == 0
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return err == nil && f == 0
	}
	return false
}
