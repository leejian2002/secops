// send.go 负责把渲染好的报告投递出去。
//
// 三条护栏：
//  1. 明文 SMTP（25 端口）默认拒绝：报告里有主机名、暴露端口、拓扑线索；
//  2. 邮件头做 CRLF 清洗，接收人先校验再拼 To，避免头部注入；
//  3. 任一通道失败都如实返回错误，不把"发了"当"发成功"。

package report

import (
	"crypto/tls"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"secops/internal/config"
)

// Delivery 是待投递的一份报告。
type Delivery struct {
	Kind     Kind
	Window   Window
	Subject  string
	Markdown string
}

// SendResult 是一次投递的结果。
type SendResult struct {
	Files      []string          `json:"files,omitempty"`
	Channels   map[string]string `json:"channels"`
	Recipients int               `json:"recipients"`
	Result     string            `json:"result"` // ok|partial|error
	Error      string            `json:"error,omitempty"`
}

// Archive 把报告写进归档目录（无论是否外发，都留一份原始件）。
func Archive(dir string, d Delivery, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s-%s.md", d.Kind, safeName(d.Window.Key))
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(d.Markdown), 0o640); err != nil {
		return "", err
	}
	return p, nil
}

func safeName(s string) string {
	r := strings.NewReplacer("/", "-", ":", "-", " ", "_", "·", "-", "（", "-", "）", "", "~", "-")
	return r.Replace(s)
}

// Deliver 按通道投递。返回结果里每个通道的状态都会写清楚。
func Deliver(cfg *config.Config, sched Schedule, d Delivery) SendResult {
	res := SendResult{Channels: map[string]string{}}
	// 接收人留空 = 继承告警渠道收件人；在投递这一层兜底，保证 CLI/Web/告警
	// 三条入口拿到的都是同一份"实际发送给谁"。
	sched.Recipients = EffectiveRecipients(cfg, sched).Recipients
	for _, ch := range sched.Channels {
		switch ch {
		case ChanFile:
			res.Channels[ChanFile] = "ok（已归档，未外发）"
		case ChanMail:
			if err := SendMail(cfg, sched, d); err != nil {
				res.Channels[ChanMail] = "error: " + err.Error()
				res.Error = joinErr(res.Error, "mail: "+err.Error())
			} else {
				res.Channels[ChanMail] = fmt.Sprintf("ok（%d 个接收人）", len(sched.Recipients))
				res.Recipients = len(sched.Recipients)
			}
		case ChanWebhook:
			if err := SendWebhook(cfg, cfg.Notify.Webhook, d); err != nil {
				res.Channels[ChanWebhook] = "error: " + err.Error()
				res.Error = joinErr(res.Error, "webhook: "+err.Error())
			} else {
				res.Channels[ChanWebhook] = "ok"
			}
		}
	}
	res.Result = "ok"
	if len(res.Channels) == 0 {
		res.Result = "error"
		res.Error = joinErr(res.Error, "没有可用的投递通道")
	} else if res.Error != "" {
		if countOK(res.Channels) > 0 {
			res.Result = "partial"
		} else {
			res.Result = "error"
		}
	}
	return res
}

func countOK(m map[string]string) int {
	n := 0
	for _, v := range m {
		if strings.HasPrefix(v, "ok") {
			n++
		}
	}
	return n
}

func joinErr(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// SendMail 用 SMTP 发纯文本邮件。
//
// 端口语义：
//
//	465 → 隐式 TLS（先握手再说话）
//	587 → STARTTLS（必须是 587/25 才走 smtp.SendMail）
//	 25 → 只有在 report.allow_plain_smtp=true 时才允许，否则直接拒绝
func SendMail(cfg *config.Config, sched Schedule, d Delivery) error {
	host := strings.TrimSpace(cfg.Notify.SMTPHost)
	if host == "" {
		return fmt.Errorf("未配置 notify.smtp_host")
	}
	if len(sched.Recipients) == 0 {
		return fmt.Errorf("没有接收人：报告里没填，告警渠道的 notify.to 也为空")
	}
	port := cfg.Notify.SMTPPort
	if port == 0 {
		port = 587
	}
	if port == 25 && !cfg.Report.AllowPlainSMTP {
		return fmt.Errorf("SMTP 端口 25 为明文投递，已在 report.allow_plain_smtp=false 下拒绝；改用 465/587 或显式开启")
	}
	from := strings.TrimSpace(cfg.Notify.From)
	if from == "" {
		from = strings.TrimSpace(cfg.Notify.SMTPUser)
	}
	if from == "" {
		return fmt.Errorf("未配置 notify.from（发件人）")
	}

	subj := SanitizeHeader(d.Subject)
	if subj == "" {
		subj = SanitizeHeader(Subject(Snapshot{Kind: d.Kind, Window: d.Window}, sched))
	}
	body := d.Markdown
	msg := buildMessage(from, sched.Recipients, subj, body)

	addr := net.JoinHostPort(host, fmt.Sprint(port))
	var auth smtp.Auth
	if cfg.Notify.SMTPUser != "" {
		auth = smtp.PlainAuth("", cfg.Notify.SMTPUser, cfg.Notify.SMTPPassword, host)
	}

	if port == 465 {
		return sendImplicitTLS(addr, host, auth, from, sched.Recipients, msg)
	}
	// 587/25：强制 STARTTLS。
	//
	// 为什么不用 smtp.SendMail：它只在服务器"支持"时才升级加密，遇到不支持的就
	// 明文发出去，而且不告诉你。报告里有主机名与暴露端口，这种静默降级不能接受。
	return sendSTARTTLS(addr, host, auth, from, sched.Recipients, msg, port == 25 && cfg.Report.AllowPlainSMTP)
}

func sendSTARTTLS(addr, host string, auth smtp.Auth, from string, to []string, msg []byte, allowPlain bool) error {
	// 显式超时：smtp.Dial 没有超时，服务器/链路不响应时会挂到内核 SYN 重试结束（~2 分钟），
	// 手工点「立即发送」的请求就跟着卡住。Dial 20s + 整段会话 90s 封顶。
	conn, err := (&net.Dialer{Timeout: 20 * time.Second}).Dial("tcp", addr)
	if err != nil {
		return fmt.Errorf("连接 SMTP 失败 %s: %w", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(90 * time.Second))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Hello("localhost"); err != nil {
		return err
	}
	if ok, _ := c.Extension("STARTTLS"); ok {
		// 上限锁 TLS 1.2：QQ 企业邮（smtp.exmail.qq.com）等部分服务器对 Go 的 TLS 1.3
		// ClientHello 不响应，握手会一直挂到超时；TLS 1.2 足以保护凭据与正文。
		if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("STARTTLS 握手失败: %w", err)
		}
	} else if !allowPlain {
		return fmt.Errorf("SMTP 服务器 %s 不支持 STARTTLS，已拒绝明文投递（如确需明文请显式开 report.allow_plain_smtp 并用 25 端口）", addr)
	}
	if auth != nil {
		if ok, _ := c.Extension("AUTH"); ok {
			if err := c.Auth(auth); err != nil {
				return fmt.Errorf("SMTP 认证失败: %w", err)
			}
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, r := range to {
		if err := c.Rcpt(r); err != nil {
			return fmt.Errorf("收件人被拒 %s: %w", r, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func sendImplicitTLS(addr, host string, auth smtp.Auth, from string, to []string, msg []byte) error {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", addr,
		&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12})
	if err != nil {
		return fmt.Errorf("TLS 连接失败 %s: %w", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(90 * time.Second))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if auth != nil {
		if ok, _ := c.Extension("AUTH"); ok {
			if err := c.Auth(auth); err != nil {
				return fmt.Errorf("SMTP 认证失败: %w", err)
			}
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, r := range to {
		if err := c.Rcpt(r); err != nil {
			return fmt.Errorf("收件人被拒 %s: %w", r, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// SanitizeHeader 去掉 CR/LF 与首尾空白，防邮件头注入。
func SanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func buildMessage(from string, to []string, subject, body string) []byte {
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + strings.Join(to, ", ") + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	b.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("X-Secops-Report: 1\r\n")
	b.WriteString("\r\n")
	b.WriteString(body)
	return []byte(b.String())
}

// SendWebhook 把摘要 + 全文按所选格式 POST 到 notify.webhook。
//
// 只发 POST JSON，不跟随跳转（避免被 302 到内网地址）；10s 超时。
// 群机器人常在 HTTP 200 的响应体里用 errcode 拒收（关键词不命中、加签错误等），
// 这里一并检查，避免"界面显示已发送、群里没有消息"。
func SendWebhook(cfg *config.Config, url string, d Delivery) error {
	url = strings.TrimSpace(url)
	if url == "" {
		return fmt.Errorf("未配置 notify.webhook")
	}
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return fmt.Errorf("webhook 只允许 http(s): %q", url)
	}
	format, err := NormalizeWebhookFormat(cfg.Notify.WebhookFormat)
	if err != nil {
		return err
	}
	// 报告有窗口；病毒告警这类即时消息没有窗口，直接省略 window 字段，
	// 避免下游看到 0001-01-01 的空时间。
	var win *Window
	if d.Window.Key != "" || !d.Window.Start.IsZero() || !d.Window.End.IsZero() {
		w := d.Window
		win = &w
	}
	now := time.Now()
	body, err := BuildWebhookBody(format, cfg.Notify.WebhookKeyword, WebhookMessage{
		Kind: string(d.Kind), Window: win, Subject: d.Subject, Markdown: d.Markdown, SentAt: now,
	})
	if err != nil {
		return err
	}
	if format == WebhookDingTalk {
		if url, err = DingTalkSignedURL(url, cfg.Notify.WebhookSecret, now); err != nil {
			return err
		}
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "secops-report/1")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook 返回 %d：%s", resp.StatusCode, truncateOneLine(string(rb), 200))
	}
	if apiErr := WebhookAPIError(format, rb); apiErr != "" {
		return fmt.Errorf("%s 拒收：%s", WebhookFormatLabel(format), apiErr)
	}
	return nil
}

// ReportKeep 是每类报告（日报/周报/月报）各保留的最近归档份数。
const ReportKeep = 36

// PruneArchives 按"每类报告各保留最近 keep 份"清理归档（keep<=0 表示不清理）。
//
// 归档文件名为 <kind>-<safeName(window.Key)>.md（如 daily-2026-12-15.md）。
// 按文件名前缀（daily-/weekly-/monthly-）分组，每组按修改时间倒序，保留最近
// keep 份，删除更早的。相比按天数清理，按份数能保证"日报永远有最近 36 份可查"，
// 不受窗口长度变化影响。
func PruneArchives(dir string, keep int, now time.Time) (int, error) {
	if keep <= 0 {
		return 0, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	// 按 kind 前缀分组，记录每个 .md 的 ModTime。
	groups := map[string][]os.FileInfo{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		// 文件名形如 daily-2026-12-15.md，取第一个 "-" 之前的部分作为 kind。
		idx := strings.Index(e.Name(), "-")
		if idx <= 0 {
			continue
		}
		kind := e.Name()[:idx]
		groups[kind] = append(groups[kind], fi)
	}
	n := 0
	for _, list := range groups {
		sort.SliceStable(list, func(i, j int) bool {
			return list[i].ModTime().After(list[j].ModTime())
		})
		for i := keep; i < len(list); i++ {
			name := list[i].Name()
			if os.Remove(filepath.Join(dir, name)) == nil {
				n++
			}
		}
	}
	return n, nil
}
