// probe_test.go 用本地假 SMTP / httptest 验证"告警渠道连通测试"：
// 不依赖外网，断言的主要是"失败分类正确"和"测试载荷带明确 test 标识"。

package report

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeSMTPOpts struct {
	advertiseAuth bool
	authReply     string
	rcptReply     string
	dataReply     string
}

type fakeSMTP struct {
	ln    net.Listener
	port  int
	msgCh chan string
	mu    sync.Mutex
	msgs  []string
}

// startFakeSMTP 起一个只会走一遍会话的假 SMTP 服务器，足够覆盖探测流程。
func startFakeSMTP(t *testing.T, o fakeSMTPOpts) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	s := &fakeSMTP{ln: ln, port: ln.Addr().(*net.TCPAddr).Port, msgCh: make(chan string, 1)}
	go func() {
		defer ln.Close()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		bw := bufio.NewWriter(c)
		write := func(s string) {
			_, _ = bw.WriteString(s + "\r\n")
			_ = bw.Flush()
		}

		write("220 fake ESMTP secops")
		inData := false
		var body strings.Builder
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if inData {
				if line == "." {
					inData = false
					s.mu.Lock()
					s.msgs = append(s.msgs, body.String())
					s.mu.Unlock()
					select {
					case s.msgCh <- body.String():
					default:
					}
					reply := o.dataReply
					if reply == "" {
						reply = "250 2.0.0 Ok: queued as TEST123"
					}
					write(reply)
					continue
				}
				body.WriteString(line + "\n")
				continue
			}
			up := strings.ToUpper(line)
			switch {
			case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
				if o.advertiseAuth {
					_, _ = bw.WriteString("250-fake\r\n250-SIZE 1024\r\n250 AUTH PLAIN LOGIN\r\n")
					_ = bw.Flush()
				} else {
					write("250 fake")
				}
			case strings.HasPrefix(up, "AUTH"):
				reply := o.authReply
				if reply == "" {
					reply = "235 2.7.0 Authentication successful"
				}
				write(reply)
			case strings.HasPrefix(up, "MAIL FROM"):
				write("250 2.1.0 Ok")
			case strings.HasPrefix(up, "RCPT TO"):
				reply := o.rcptReply
				if reply == "" {
					reply = "250 2.1.5 Ok"
				}
				write(reply)
			case up == "DATA":
				inData = true
				body.Reset()
				write("354 End data with <CR><LF>.<CR><LF>")
			case up == "QUIT":
				write("221 Bye")
				return
			default:
				write("502 5.5.2 Command not implemented")
			}
		}
	}()
	return s
}

func (s *fakeSMTP) close() { _ = s.ln.Close() }

func TestProbeMailSuccess(t *testing.T) {
	srv := startFakeSMTP(t, fakeSMTPOpts{advertiseAuth: true})
	defer srv.close()

	res := ProbeMail(MailProbeOptions{
		Host: "127.0.0.1", Port: srv.port, User: "ops@example.com", Password: "secret",
		From: "ops@example.com", To: []string{"a@example.com", "b@example.com"},
		AllowPlainSMTP: true, Timeout: 5 * time.Second,
	})
	if !res.OK {
		t.Fatalf("测试应成功: kind=%s err=%s", res.ErrorKind, res.Error)
	}
	if res.Authed != true {
		t.Fatalf("服务器声明 AUTH 且给出了密码，应记录已认证")
	}
	if res.Recipients != 2 {
		t.Fatalf("收件人数应为 2，实际 %d", res.Recipients)
	}
	if !strings.Contains(res.Status, "queued as TEST123") {
		t.Fatalf("应回显服务器最终响应，实际 %q", res.Status)
	}

	select {
	case msg := <-srv.msgCh:
		if !strings.Contains(msg, "X-Secops-Test: 1") {
			t.Fatalf("测试邮件必须带 X-Secops-Test 头:\n%s", msg)
		}
		if !strings.Contains(msg, "测试邮件") {
			t.Fatalf("测试邮件正文要有明确测试标识:\n%s", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("假 SMTP 没收到测试邮件正文")
	}
}

func TestProbeMailAuthFailed(t *testing.T) {
	srv := startFakeSMTP(t, fakeSMTPOpts{advertiseAuth: true, authReply: "535 5.7.8 Authentication failed"})
	defer srv.close()

	res := ProbeMail(MailProbeOptions{
		Host: "127.0.0.1", Port: srv.port, User: "ops@example.com", Password: "wrong",
		From: "ops@example.com", To: []string{"a@example.com"},
		AllowPlainSMTP: true, Timeout: 5 * time.Second,
	})
	if res.OK {
		t.Fatal("认证失败时不应返回成功")
	}
	if res.ErrorKind != "auth" {
		t.Fatalf("失败分类应为 auth，实际 %q（%s）", res.ErrorKind, res.Error)
	}
}

func TestProbeMailRecipientRejected(t *testing.T) {
	srv := startFakeSMTP(t, fakeSMTPOpts{rcptReply: "550 5.1.1 No such user"})
	defer srv.close()

	res := ProbeMail(MailProbeOptions{
		Host: "127.0.0.1", Port: srv.port, From: "ops@example.com",
		To: []string{"nobody@example.com"}, AllowPlainSMTP: true, Timeout: 5 * time.Second,
	})
	if res.OK {
		t.Fatal("收件人被拒时不应返回成功")
	}
	if res.ErrorKind != "recipient_rejected" {
		t.Fatalf("失败分类应为 recipient_rejected，实际 %q（%s）", res.ErrorKind, res.Error)
	}
	if !strings.Contains(res.Error, "nobody@example.com") {
		t.Fatalf("错误里要指明被拒的收件人: %s", res.Error)
	}
}

func TestProbeMailConnectRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	res := ProbeMail(MailProbeOptions{
		Host: "127.0.0.1", Port: port, From: "ops@example.com",
		To: []string{"a@example.com"}, AllowPlainSMTP: true, Timeout: 3 * time.Second,
	})
	if res.OK {
		t.Fatal("端口未监听时不应返回成功")
	}
	if res.ErrorKind != "connect_refused" {
		t.Fatalf("失败分类应为 connect_refused，实际 %q（%s）", res.ErrorKind, res.Error)
	}
}

func TestProbeMailPlaintextOnPort25Refused(t *testing.T) {
	res := ProbeMail(MailProbeOptions{
		Host: "127.0.0.1", Port: 25, From: "ops@example.com", To: []string{"a@example.com"},
		AllowPlainSMTP: false, Timeout: time.Second,
	})
	if res.OK || res.ErrorKind != "plaintext_refused" {
		t.Fatalf("25 端口未显式放行时应拦下，实际 kind=%q err=%s", res.ErrorKind, res.Error)
	}
}

func TestProbeWebhookOK(t *testing.T) {
	var (
		got   map[string]any
		mu    sync.Mutex
		hasTx bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hasTx = r.Header.Get("X-Secops-Test") == "1"
		_ = json.NewDecoder(r.Body).Decode(&got)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"errcode":0,"msg":"ok"}`)
	}))
	defer srv.Close()

	res := ProbeWebhook(WebhookProbeOptions{URL: srv.URL + "/hook?token=topsecret", Timeout: 5 * time.Second})
	if !res.OK {
		t.Fatalf("webhook 应成功: kind=%s err=%s", res.ErrorKind, res.Error)
	}
	if res.StatusCode != 200 {
		t.Fatalf("应回显 200，实际 %d", res.StatusCode)
	}
	if strings.Contains(res.Target, "topsecret") {
		t.Fatalf("回显目标不能带 token: %s", res.Target)
	}
	mu.Lock()
	defer mu.Unlock()
	if !hasTx {
		t.Fatal("webhook 测试必须带 X-Secops-Test: 1 头")
	}
	if got["test"] != true {
		t.Fatalf("载荷要有 test:true 标识，实际 %v", got)
	}
}

func TestProbeWebhookNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "upstream boom")
	}))
	defer srv.Close()

	res := ProbeWebhook(WebhookProbeOptions{URL: srv.URL, Timeout: 5 * time.Second})
	if res.OK {
		t.Fatal("HTTP 502 不应算成功")
	}
	if res.ErrorKind != "http" {
		t.Fatalf("失败分类应为 http，实际 %q", res.ErrorKind)
	}
	if !strings.Contains(res.Error, "502") || !strings.Contains(res.Error, "upstream boom") {
		t.Fatalf("错误要带状态码与响应片段: %s", res.Error)
	}
}
