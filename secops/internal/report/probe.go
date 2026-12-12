// probe.go 实现管理台的"告警渠道连通测试"：真的发一封测试邮件、真的打一次 webhook，
// 把耗时、服务器响应和失败类别如实回给界面。
//
// 为什么另写一条 SMTP 探测而不是直接调 SendMail：
// 测试按钮要告诉运维"服务器到底说了什么"（认证被拒？收件人不存在？证书不对？），
// 而 net/smtp 的封装把中间响应吞掉了。这里用 textproto 手动走一遍与 SendMail
// 相同的强制 STARTTLS 流程，保证"测试通过"的配置，真实发送也走得通。

package report

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// TestMailSubject 是测试邮件的主题：带明显测试标识，避免被当成真实告警。
const TestMailSubject = "[secops] 告警渠道连通测试（测试邮件，可忽略）"

// TestWebhookSubject 是测试 webhook 的标题，同样带测试标识。
const TestWebhookSubject = "[secops] 告警渠道连通测试（测试 webhook，可忽略）"

// MailProbeOptions 是探测一次 SMTP 所需的全部参数（可来自尚未保存的表单）。
type MailProbeOptions struct {
	Host           string
	Port           int
	User           string
	Password       string
	From           string
	To             []string
	AllowPlainSMTP bool
	Timeout        time.Duration
}

// WebhookProbeOptions 是探测一次 webhook 的参数。
type WebhookProbeOptions struct {
	URL string
	// Format/Keyword/Secret 决定请求体结构与钉钉的校验方式，可来自尚未保存的表单。
	Format  string
	Keyword string
	Secret  string
	Timeout time.Duration
}

// ProbeResult 是连通测试的结果，字段都直接面向界面展示。
type ProbeResult struct {
	OK         bool   `json:"ok"`
	Kind       string `json:"kind"`
	Target     string `json:"target"`
	Mode       string `json:"mode,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	// Banner 是 SMTP 服务器问候语，Status 是最终接收响应（如 queued as ...）。
	Banner string `json:"banner,omitempty"`
	// Format 是 webhook 实际使用的格式（generic|wecom|dingtalk|feishu|slack）。
	Format string `json:"format,omitempty"`
	// SuggestedFormat 是按 URL 域名推荐的格式；与 Format 不同时界面应提示改选。
	SuggestedFormat string `json:"suggested_format,omitempty"`
	StartTLS        bool   `json:"starttls"`
	Authed          bool   `json:"authed"`
	Status          string `json:"status,omitempty"`
	StatusCode      int    `json:"status_code,omitempty"`
	Response        string `json:"response,omitempty"`
	Recipients      int    `json:"recipients,omitempty"`
	Note            string `json:"note,omitempty"`
	// ErrorKind 是失败分类：config|dns|connect_refused|timeout|tls|auth|
	// recipient_rejected|sender_rejected|plaintext_refused|http|network|smtp
	ErrorKind string `json:"error_kind,omitempty"`
	Error     string `json:"error,omitempty"`
}

func probeFail(res ProbeResult, start time.Time, kind, msg string) ProbeResult {
	res.OK = false
	res.ErrorKind = kind
	res.Error = msg
	res.DurationMS = time.Since(start).Milliseconds()
	return res
}

func probeFailNet(res ProbeResult, start time.Time, err error, target string) ProbeResult {
	kind, msg := classifyNetErr(err, target)
	return probeFail(res, start, kind, msg)
}

// ProbeMail 走一遍"连接 → EHLO → STARTTLS → 认证 → MAIL/RCPT/DATA"并真发一封测试信。
func ProbeMail(o MailProbeOptions) ProbeResult {
	start := time.Now()
	res := ProbeResult{Kind: "mail"}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	host := strings.TrimSpace(o.Host)
	if host == "" {
		return probeFail(res, start, "config", "未填写 SMTP 服务器")
	}
	port := o.Port
	if port == 0 {
		port = 587
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	res.Target = addr
	switch port {
	case 465:
		res.Mode = "implicit_tls"
	case 25:
		res.Mode = "starttls（明文端口）"
	default:
		res.Mode = "starttls"
	}
	if port == 25 && !o.AllowPlainSMTP {
		return probeFail(res, start, "plaintext_refused",
			"SMTP 端口 25 是明文投递：改用 465/587，或在 config.json 打开 report.allow_plain_smtp")
	}
	if len(o.To) == 0 {
		return probeFail(res, start, "config", "没有收件人：请先填接收人（或保存告警渠道后再测）")
	}
	res.Recipients = len(o.To)
	from := strings.TrimSpace(o.From)
	if from == "" {
		from = strings.TrimSpace(o.User)
	}
	if from == "" {
		return probeFail(res, start, "config", "未配置发件人（notify.from 或 notify.smtp_user）")
	}

	conn, err := dialSMTP(host, port, timeout)
	if err != nil {
		return probeFailNet(res, start, err, addr)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	tp := textproto.NewConn(conn)
	read := func() (int, string, error) { return tp.ReadResponse(0) }

	code, msg, err := read()
	if err != nil {
		return probeFailNet(res, start, err, addr)
	}
	if code != 220 {
		return probeFail(res, start, "smtp",
			fmt.Sprintf("服务器未按协议打招呼（%d %s）", code, oneLine(msg)))
	}
	res.Banner = truncateOneLine(msg, 200)

	exts, code, msg, err := probeHello(tp)
	if err != nil {
		return probeFailNet(res, start, err, addr)
	}
	if code != 250 {
		return probeFail(res, start, "smtp", fmt.Sprintf("EHLO/HELO 被拒（%d %s）", code, oneLine(msg)))
	}

	if port != 465 {
		if exts["STARTTLS"] {
			if err := tp.PrintfLine("STARTTLS"); err != nil {
				return probeFailNet(res, start, err, addr)
			}
			code, msg, err = read()
			if err != nil {
				return probeFailNet(res, start, err, addr)
			}
			if code != 220 {
				return probeFail(res, start, "tls",
					fmt.Sprintf("服务器拒绝 STARTTLS（%d %s）", code, oneLine(msg)))
			}
			// 与真实投递一致锁 TLS 1.2：部分服务器对 Go 的 TLS 1.3 ClientHello 不响应。
			tc := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12})
			if err := tc.Handshake(); err != nil {
				return probeFailNet(res, start, err, addr)
			}
			conn = tc
			tp = textproto.NewConn(conn)
			read = func() (int, string, error) { return tp.ReadResponse(0) }
			res.StartTLS = true
			exts, code, msg, err = probeHello(tp)
			if err != nil {
				return probeFailNet(res, start, err, addr)
			}
			if code != 250 {
				return probeFail(res, start, "smtp", fmt.Sprintf("STARTTLS 后 EHLO 失败（%d %s）", code, oneLine(msg)))
			}
		} else if !o.AllowPlainSMTP {
			return probeFail(res, start, "plaintext_refused",
				"SMTP 服务器不支持 STARTTLS，已拒绝明文投递（如确需明文：用 25 端口并显式打开 report.allow_plain_smtp）")
		}
	} else {
		res.StartTLS = true
	}

	if strings.TrimSpace(o.User) != "" {
		if exts["AUTH"] {
			payload := base64.StdEncoding.EncodeToString([]byte("\x00" + o.User + "\x00" + o.Password))
			if err := tp.PrintfLine("AUTH PLAIN %s", payload); err != nil {
				return probeFailNet(res, start, err, addr)
			}
			code, msg, err = read()
			if err != nil {
				return probeFailNet(res, start, err, addr)
			}
			if code != 235 {
				return probeFail(res, start, "auth",
					fmt.Sprintf("SMTP 认证失败（%d %s）：检查用户名/密码（多数邮箱要用授权码），或该服务器要求其它认证方式",
						code, oneLine(msg)))
			}
			res.Authed = true
		} else {
			res.Note = "服务器未声明 AUTH，已跳过认证"
		}
	}

	if err := tp.PrintfLine("MAIL FROM:<%s>", from); err != nil {
		return probeFailNet(res, start, err, addr)
	}
	code, msg, err = read()
	if err != nil {
		return probeFailNet(res, start, err, addr)
	}
	if code/100 != 2 {
		return probeFail(res, start, "sender_rejected",
			fmt.Sprintf("发件人被拒 %s（%d %s）：确认发件人与登录账号同域或已获授权", from, code, oneLine(msg)))
	}
	for _, r := range o.To {
		if err := tp.PrintfLine("RCPT TO:<%s>", r); err != nil {
			return probeFailNet(res, start, err, addr)
		}
		code, msg, err = read()
		if err != nil {
			return probeFailNet(res, start, err, addr)
		}
		if code != 250 && code != 251 {
			return probeFail(res, start, "recipient_rejected",
				fmt.Sprintf("收件人被拒 %s（%d %s）：邮箱不存在或对方拒收", r, code, oneLine(msg)))
		}
	}

	if err := tp.PrintfLine("DATA"); err != nil {
		return probeFailNet(res, start, err, addr)
	}
	code, msg, err = read()
	if err != nil {
		return probeFailNet(res, start, err, addr)
	}
	if code != 354 {
		return probeFail(res, start, "smtp", fmt.Sprintf("服务器拒绝 DATA（%d %s）", code, oneLine(msg)))
	}
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown"
	}
	w := tp.DotWriter()
	_, werr := w.Write(buildTestMessage(from, o.To, TestMailSubject, testMailBody(hostname, from, o.To)))
	cerr := w.Close()
	if werr != nil || cerr != nil {
		return probeFailNet(res, start, firstErr(werr, cerr), addr)
	}
	code, msg, err = read()
	if err != nil {
		return probeFailNet(res, start, err, addr)
	}
	if code/100 != 2 {
		return probeFail(res, start, "smtp", fmt.Sprintf("服务器未接收测试邮件（%d %s）", code, oneLine(msg)))
	}
	res.Status = truncateOneLine(msg, 240)

	_ = tp.PrintfLine("QUIT")
	_, _, _ = read()

	res.OK = true
	res.DurationMS = time.Since(start).Milliseconds()
	return res
}

// ProbeWebhook 向 webhook 真发一次带 test 标记的 POST，并回显状态码与响应片段。
func ProbeWebhook(o WebhookProbeOptions) ProbeResult {
	start := time.Now()
	res := ProbeResult{Kind: "webhook"}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	format, ferr := NormalizeWebhookFormat(o.Format)
	if ferr != nil {
		return probeFail(res, start, "config", ferr.Error())
	}
	res.Format = format
	raw := strings.TrimSpace(o.URL)
	res.Target = MaskURL(raw)
	res.SuggestedFormat = SuggestWebhookFormat(raw)
	if raw == "" {
		return probeFail(res, start, "config", "未配置 webhook URL")
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		return probeFail(res, start, "config", "webhook 只允许 http(s)：目标被隐藏为 "+res.Target)
	}
	if o.Secret != "" && format != WebhookDingTalk {
		return probeFail(res, start, "config", "加签密钥只用于钉钉格式；当前格式是 "+WebhookFormatLabel(format))
	}
	now := time.Now()
	payload, err := BuildWebhookBody(format, o.Keyword, WebhookMessage{
		Kind: "test", Subject: TestWebhookSubject,
		Markdown: "这是一条来自 secops 管理台的连通测试，不是病毒告警、不是运行报告，可忽略。",
		SentAt:   now, Test: true,
	})
	if err != nil {
		return probeFail(res, start, "config", "构造测试载荷失败："+probeErrText(err))
	}
	if format == WebhookDingTalk {
		if raw, err = DingTalkSignedURL(raw, o.Secret, now); err != nil {
			return probeFail(res, start, "config", "钉钉加签失败："+probeErrText(err))
		}
	}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(http.MethodPost, raw, strings.NewReader(string(payload)))
	if err != nil {
		return probeFail(res, start, "config", "webhook URL 非法："+probeErrText(err))
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "secops-test/1")
	req.Header.Set("X-Secops-Test", "1")
	resp, err := client.Do(req)
	if err != nil {
		return probeFailNet(res, start, err, res.Target)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	res.StatusCode = resp.StatusCode
	res.Response = truncateOneLine(string(body), 240)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := res.Response
		if detail == "" {
			detail = "（空响应体）"
		}
		return probeFail(res, start, "http", fmt.Sprintf("webhook 返回 HTTP %d：%s", resp.StatusCode, detail))
	}
	// 群机器人用 HTTP 200 + errcode 表示拒收（关键词不命中、加签错误、频率超限等）。
	if apiErr := WebhookAPIError(format, body); apiErr != "" {
		return probeFail(res, start, "http",
			fmt.Sprintf("%s 拒收：%s；响应：%s", WebhookFormatLabel(format), apiErr, res.Response))
	}
	res.OK = true
	res.DurationMS = time.Since(start).Milliseconds()
	return res
}

// dialSMTP 带超时拨号；465 直接 TLS 握手。
func dialSMTP(host string, port int, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if port == 465 {
		// 与 send.go 一致锁 TLS 1.2，避免服务器对 Go 的 TLS 1.3 握手不响应。
		return tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12})
	}
	return d.Dial("tcp", addr)
}

// probeHello 先 EHLO；老服务器不认 EHLO 时退回 HELO（此时没有 STARTTLS/AUTH 扩展）。
func probeHello(tp *textproto.Conn) (map[string]bool, int, string, error) {
	if err := tp.PrintfLine("EHLO secops"); err != nil {
		return nil, 0, "", err
	}
	code, msg, err := tp.ReadResponse(0)
	if err != nil {
		return nil, code, msg, err
	}
	if code == 250 {
		return parseEhlo(msg), code, msg, nil
	}
	if err := tp.PrintfLine("HELO secops"); err != nil {
		return nil, 0, "", err
	}
	code, msg, err = tp.ReadResponse(0)
	return map[string]bool{}, code, msg, err
}

// parseEhlo 提取扩展名（最后一行是多行响应的续行，textproto 用 \n 连接）。
func parseEhlo(msg string) map[string]bool {
	exts := map[string]bool{}
	for i, line := range strings.Split(msg, "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(strings.ToUpper(line))
		if len(f) > 0 {
			exts[f[0]] = true
		}
	}
	return exts
}

// classifyNetErr 把底层网络/证书错误翻译成可操作的分类与中文提示。
func classifyNetErr(err error, target string) (kind, msg string) {
	if err == nil {
		err = errors.New("未知错误")
	}
	var de *net.DNSError
	if errors.As(err, &de) {
		return "dns", fmt.Sprintf("域名解析失败 %s：%s（检查主机名拼写与 DNS）", target, de.Err)
	}
	var ne net.Error
	if (errors.As(err, &ne) && ne.Timeout()) || errors.Is(err, os.ErrDeadlineExceeded) {
		return "timeout", fmt.Sprintf("连接 %s 超时：检查网络、防火墙与端口是否放行", target)
	}
	var (
		ua x509.UnknownAuthorityError
		he x509.HostnameError
		ci x509.CertificateInvalidError
		rh tls.RecordHeaderError
	)
	if errors.As(err, &ua) || errors.As(err, &he) || errors.As(err, &ci) || errors.As(err, &rh) {
		return "tls", fmt.Sprintf("TLS/证书校验失败 %s：%s（自签证书或主机名不匹配；587+STARTTLS 通常更省事）",
			target, probeErrText(err))
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "refused") {
		return "connect_refused", fmt.Sprintf("连接 %s 被拒绝：端口没开或服务不在监听（确认端口与防火墙）", target)
	}
	return "network", fmt.Sprintf("连接 %s 失败：%s", target, probeErrText(err))
}

// MaskURL 只保留 scheme://host：webhook 的路径/查询串常带 token，不回显明文。
func MaskURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "（URL 非法）"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

func buildTestMessage(from string, to []string, subject, body string) []byte {
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + strings.Join(to, ", ") + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	b.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("X-Secops-Test: 1\r\n")
	b.WriteString("\r\n")
	b.WriteString(body)
	return []byte(b.String())
}

func testMailBody(hostname, from string, to []string) string {
	var b strings.Builder
	b.WriteString("# secops 告警渠道连通测试\n\n")
	fmt.Fprintf(&b, "- 来源: %s 管理台「通知与情报 → 告警渠道 → 测试邮件」\n", hostname)
	fmt.Fprintf(&b, "- 时间: %s\n", time.Now().Format(time.RFC3339))
	fmt.Fprintf(&b, "- 发件人: %s\n", from)
	fmt.Fprintf(&b, "- 收件人: %s\n\n", strings.Join(to, ", "))
	b.WriteString("这是一封**测试邮件**，用于确认 SMTP 主机、端口、加密方式、认证与收件人都能走通。\n")
	b.WriteString("它不是病毒告警，也不是运行报告，收到即可忽略。\n")
	return b.String()
}

func firstErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// oneLine 把多行 SMTP 响应压成一行，避免界面被换行撑乱。
func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")), " ")
}

func truncateOneLine(s string, max int) string {
	s = oneLine(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

func probeErrText(err error) string {
	if err == nil {
		return ""
	}
	return truncateOneLine(err.Error(), 200)
}
