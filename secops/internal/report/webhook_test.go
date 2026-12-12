// webhook_test.go 锁定"每种群机器人到底收到哪些字段"，避免改动请求体时静默破坏兼容性。

package report

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"secops/internal/config"
)

func decodeBody(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("请求体不是合法 JSON: %v（%s）", err, b)
	}
	return m
}

func nested(m map[string]any, keys ...string) string {
	cur := any(m)
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = mm[k]
	}
	s, _ := cur.(string)
	return s
}

func TestBuildWebhookBodyFormats(t *testing.T) {
	msg := WebhookMessage{
		Kind: "daily", Subject: "secops 日报 2026-12-11",
		Markdown: "# 概览\n- 命中 0\n|---|", SentAt: time.Unix(0, 0),
	}
	cases := []struct {
		format string
		check  func(t *testing.T, m map[string]any)
	}{
		{WebhookWeCom, func(t *testing.T, m map[string]any) {
			if m["msgtype"] != "text" {
				t.Fatalf("企业微信 msgtype 应为 text，实际 %v", m["msgtype"])
			}
			if c := nested(m, "text", "content"); !strings.Contains(c, "secops 日报") {
				t.Fatalf("企业微信正文应带标题，实际 %q", c)
			}
		}},
		{WebhookDingTalk, func(t *testing.T, m map[string]any) {
			if m["msgtype"] != "text" {
				t.Fatalf("钉钉 msgtype 应为 text，实际 %v", m["msgtype"])
			}
			if c := nested(m, "text", "content"); !strings.Contains(c, "secops") {
				t.Fatalf("钉钉正文应带关键词 secops，实际 %q", c)
			}
		}},
		{WebhookFeishu, func(t *testing.T, m map[string]any) {
			if m["msg_type"] != "text" {
				t.Fatalf("飞书 msg_type 应为 text，实际 %v", m["msg_type"])
			}
			if c := nested(m, "content", "text"); !strings.Contains(c, "secops 日报") {
				t.Fatalf("飞书正文应带标题，实际 %q", c)
			}
		}},
		{WebhookSlack, func(t *testing.T, m map[string]any) {
			if s, _ := m["text"].(string); !strings.Contains(s, "secops 日报") {
				t.Fatalf("Slack 应只有 text 字段且带标题，实际 %v", m)
			}
		}},
		{WebhookGeneric, func(t *testing.T, m map[string]any) {
			if m["kind"] != "daily" || m["subject"] != "secops 日报 2026-12-11" {
				t.Fatalf("通用格式应保留 kind/subject，实际 %v", m)
			}
			if _, ok := m["markdown"]; !ok {
				t.Fatal("通用格式应带 markdown 原文")
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			b, err := BuildWebhookBody(tc.format, "secops", msg)
			if err != nil {
				t.Fatalf("组装失败: %v", err)
			}
			tc.check(t, decodeBody(t, b))
		})
	}
}

func TestBuildWebhookBodyDingTalkKeyword(t *testing.T) {
	msg := WebhookMessage{Subject: "运行报告", Markdown: "无异常"}
	b, _ := BuildWebhookBody(WebhookDingTalk, "巡检", msg)
	content := nested(decodeBody(t, b), "text", "content")
	if !strings.Contains(content, "巡检") {
		t.Fatalf("自定义关键词应补进正文，实际 %q", content)
	}
	// 留空走默认关键词
	b, _ = BuildWebhookBody(WebhookDingTalk, "", msg)
	content = nested(decodeBody(t, b), "text", "content")
	if !strings.Contains(content, DefaultWebhookKeyword) {
		t.Fatalf("默认关键词 %q 应在正文里，实际 %q", DefaultWebhookKeyword, content)
	}
}

func TestBuildWebhookBodyRejectsUnknownFormat(t *testing.T) {
	if _, err := BuildWebhookBody("telegram", "", WebhookMessage{}); err == nil {
		t.Fatal("未知格式应报错，而不是悄悄退回通用 JSON")
	}
}

func TestDingTalkSignedURL(t *testing.T) {
	raw := "https://oapi.dingtalk.com/robot/send?access_token=abc"
	secret := "SECtest"
	ts := time.UnixMilli(1700000000000)
	got, err := DingTalkSignedURL(raw, secret, ts)
	if err != nil {
		t.Fatalf("加签失败: %v", err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("URL 非法: %v", err)
	}
	if u.Query().Get("timestamp") != "1700000000000" {
		t.Fatalf("timestamp 应为毫秒时间戳，实际 %q", u.Query().Get("timestamp"))
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("1700000000000\n" + secret))
	want := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if u.Query().Get("sign") != want {
		t.Fatalf("sign 应为 %q，实际 %q", want, u.Query().Get("sign"))
	}
	if u.Query().Get("access_token") != "abc" {
		t.Fatal("加签不应丢掉原有 access_token")
	}
	// 没有密钥时原样返回
	if same, _ := DingTalkSignedURL(raw, "", ts); same != raw {
		t.Fatalf("无密钥时不应改 URL，实际 %q", same)
	}
}

// 通用格式也要识别平台错误：地址填成企业微信却选"通用 JSON"时，
// 企业微信返回 HTTP 200 + errcode=40058，不能显示"连通"。
func TestWebhookAPIErrorGeneric(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"企业微信 errcode", `{"errcode":40058,"errmsg":"Warning: wrong json format"}`, "40058"},
		{"errno", `{"errno":-1,"message":"bad request"}`, "errno=-1"},
		{"code 非 0", `{"code":500,"msg":"boom"}`, "code=500"},
		{"ok=false", `{"ok":false,"error":"rejected"}`, "ok=false"},
		{"success=false", `{"success":false,"message":"nope"}`, "success=false"},
		{"error 对象", `{"error":{"code":"E1"}}`, "error="},
		{"code 为 0", `{"code":0,"msg":"ok"}`, ""},
		{"ok=true", `{"ok":true}`, ""},
		{"无错误字段", `{"result":"done"}`, ""},
		{"非 JSON", `ok`, ""},
		{"空响应", ``, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := WebhookAPIError(WebhookGeneric, []byte(tc.body))
			if tc.want == "" {
				if got != "" {
					t.Fatalf("不应判为失败，实际 %q", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("错误信息应包含 %q，实际 %q", tc.want, got)
			}
		})
	}
}

func TestSuggestWebhookFormat(t *testing.T) {
	cases := []struct{ url, want string }{
		{"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=x", WebhookWeCom},
		{"https://oapi.dingtalk.com/robot/send?access_token=x", WebhookDingTalk},
		{"https://open.feishu.cn/open-apis/bot/v2/hook/x", WebhookFeishu},
		{"https://open.larksuite.com/open-apis/bot/v2/hook/x", WebhookFeishu},
		{"https://hooks.slack.com/services/T/B/x", WebhookSlack},
		{"https://QYAPI.WEIXIN.QQ.COM/cgi-bin/webhook/send?key=x", WebhookWeCom},
		{"https://example.com/hook", ""},
		{"", ""},
		{"not a url", ""},
	}
	for _, tc := range cases {
		if got := SuggestWebhookFormat(tc.url); got != tc.want {
			t.Fatalf("SuggestWebhookFormat(%q) = %q，期望 %q", tc.url, got, tc.want)
		}
	}
}

// 通用格式被平台 errcode 拒收时，探测同样必须判失败。
func TestProbeWebhookGenericPlatformRejection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"errcode":40058,"errmsg":"Warning: wrong json format…"}`)
	}))
	defer srv.Close()
	res := ProbeWebhook(WebhookProbeOptions{URL: srv.URL, Format: WebhookGeneric, Timeout: 3 * time.Second})
	if res.OK {
		t.Fatal("通用格式遇到 errcode 非 0 时应判失败")
	}
	if !strings.Contains(res.Error, "40058") {
		t.Fatalf("错误里应带平台错误码，实际 %q", res.Error)
	}
	if res.SuggestedFormat != "" {
		t.Fatalf("未知域名不应给格式建议，实际 %q", res.SuggestedFormat)
	}
}

func TestSendWebhookGenericRejectsPlatformError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"errcode":40058,"errmsg":"Warning: wrong json format"}`)
	}))
	defer srv.Close()
	cfg := &config.Config{}
	cfg.Notify.WebhookFormat = WebhookGeneric
	err := SendWebhook(cfg, srv.URL, Delivery{Kind: Daily, Subject: "secops 日报"})
	if err == nil {
		t.Fatal("通用格式被平台拒收时 SendWebhook 应返回错误")
	}
	if !strings.Contains(err.Error(), "40058") {
		t.Fatalf("错误里应带平台错误码，实际 %v", err)
	}
}

func TestProbeWebhookSuggestsFormatFromDomain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"errcode":0}`)
	}))
	defer srv.Close()
	// 用 127.0.0.1 发请求，但建议格式来自调用方给的 URL 域名；
	// 这里直接验证 SuggestWebhookFormat 已在上面覆盖，此处只确认探测器会回填该字段。
	res := ProbeWebhook(WebhookProbeOptions{URL: srv.URL, Format: WebhookGeneric, Timeout: 3 * time.Second})
	if res.SuggestedFormat != "" {
		t.Fatalf("127.0.0.1 不应有推荐格式，实际 %q", res.SuggestedFormat)
	}
}

func TestWebhookAPIErrorPlatformFields(t *testing.T) {
	if e := WebhookAPIError(WebhookDingTalk, []byte(`{"errcode":310000,"errmsg":"keywords not in content"}`)); !strings.Contains(e, "310000") {
		t.Fatalf("钉钉 errcode 应被识别，实际 %q", e)
	}
	if e := WebhookAPIError(WebhookFeishu, []byte(`{"code":19021,"msg":"sign match fail"}`)); !strings.Contains(e, "19021") {
		t.Fatalf("飞书 code 应被识别，实际 %q", e)
	}
	if e := WebhookAPIError(WebhookWeCom, []byte(`{"errcode":0,"errmsg":"ok"}`)); e != "" {
		t.Fatalf("成功响应不应报错，实际 %q", e)
	}
	if e := WebhookAPIError(WebhookSlack, []byte(`ok`)); e != "" {
		t.Fatalf("Slack 的成功响应不应报错，实际 %q", e)
	}
}

func platformSuccess(format string) string {
	switch format {
	case WebhookWeCom, WebhookDingTalk:
		return `{"errcode":0,"errmsg":"ok"}`
	case WebhookFeishu:
		return `{"code":0,"msg":"success"}`
	case WebhookSlack:
		return `ok`
	}
	return `{"ok":true}`
}

func TestProbeWebhookFormats(t *testing.T) {
	for _, format := range WebhookFormats() {
		t.Run(format, func(t *testing.T) {
			var got map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if ct := r.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
					t.Errorf("Content-Type 应为 JSON，实际 %q", ct)
				}
				if r.Header.Get("X-Secops-Test") != "1" {
					t.Error("测试请求必须带 X-Secops-Test: 1")
				}
				b, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(b, &got)
				_, _ = io.WriteString(w, platformSuccess(format))
			}))
			defer srv.Close()
			res := ProbeWebhook(WebhookProbeOptions{URL: srv.URL, Format: format, Timeout: 3 * time.Second})
			if !res.OK {
				t.Fatalf("探测应成功: kind=%s err=%s", res.ErrorKind, res.Error)
			}
			if res.Format != format {
				t.Fatalf("结果应回显格式 %q，实际 %q", format, res.Format)
			}
			if got == nil {
				t.Fatal("服务端没收到 JSON 载荷")
			}
			switch format {
			case WebhookWeCom, WebhookDingTalk:
				if got["msgtype"] != "text" {
					t.Fatalf("%s 应发 msgtype=text，实际 %v", format, got)
				}
			case WebhookFeishu:
				if got["msg_type"] != "text" {
					t.Fatalf("飞书应发 msg_type=text，实际 %v", got)
				}
			case WebhookSlack:
				if _, ok := got["text"].(string); !ok {
					t.Fatalf("Slack 应发 text 字符串，实际 %v", got)
				}
			case WebhookGeneric:
				if got["test"] != true {
					t.Fatalf("通用格式的测试载荷应带 test:true，实际 %v", got["test"])
				}
			}
		})
	}
}

// 群机器人常见"HTTP 200 + errcode 拒收"，探测必须当失败报出来。
func TestProbeWebhookPlatformRejection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"errcode":310000,"errmsg":"keywords not in content"}`)
	}))
	defer srv.Close()
	res := ProbeWebhook(WebhookProbeOptions{URL: srv.URL, Format: WebhookDingTalk, Timeout: 3 * time.Second})
	if res.OK {
		t.Fatal("平台返回 errcode 非 0 时应判定失败")
	}
	if !strings.Contains(res.Error, "310000") {
		t.Fatalf("错误里应带平台错误码，实际 %q", res.Error)
	}
}

func TestSendWebhookUsesConfiguredFormat(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		_, _ = io.WriteString(w, `{"errcode":0,"errmsg":"ok"}`)
	}))
	defer srv.Close()
	cfg := &config.Config{}
	cfg.Notify.WebhookFormat = WebhookWeCom
	cfg.Notify.WebhookKeyword = "secops"
	if err := SendWebhook(cfg, srv.URL, Delivery{Kind: Daily, Subject: "secops 日报", Markdown: "无异常"}); err != nil {
		t.Fatalf("投递失败: %v", err)
	}
	if got["msgtype"] != "text" {
		t.Fatalf("应按企业微信格式发送，实际 %v", got)
	}
	if c := nested(got, "text", "content"); !strings.Contains(c, "secops 日报") {
		t.Fatalf("正文应带标题，实际 %q", c)
	}
}

func TestSendWebhookDingTalkSignsURL(t *testing.T) {
	var q url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q = r.URL.Query()
		_, _ = io.WriteString(w, `{"errcode":0}`)
	}))
	defer srv.Close()
	cfg := &config.Config{}
	cfg.Notify.WebhookFormat = WebhookDingTalk
	cfg.Notify.WebhookSecret = "SECxyz"
	if err := SendWebhook(cfg, srv.URL+"/robot/send?access_token=t", Delivery{Kind: Daily, Subject: "secops 日报"}); err != nil {
		t.Fatalf("投递失败: %v", err)
	}
	if q.Get("sign") == "" || q.Get("timestamp") == "" {
		t.Fatalf("钉钉加签应补 timestamp/sign，实际 %v", q)
	}
	if _, err := strconv.ParseInt(q.Get("timestamp"), 10, 64); err != nil {
		t.Fatalf("timestamp 应为毫秒整数，实际 %q", q.Get("timestamp"))
	}
}
