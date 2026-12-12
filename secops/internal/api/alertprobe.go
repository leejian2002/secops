// alertprobe.go 实现「告警渠道连通测试」：邮件真发一封测试信，webhook 真打一次。
//
// 边界：
//   - 允许用表单里尚未保存的值测试；没填的项回落到当前生效配置；
//   - 密码只在内存里用一次：不回显、不写审计、不进日志；
//   - 同一通道 10 秒冷却，避免连点把对方 SMTP / 群机器人刷成骚扰；
//   - 每次真实探测都写审计（notify.test），失败也要留痕，方便回溯"谁在什么时候测过"。

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/report"
)

const alertTestCooldown = 10 * time.Second

type alertTestReq struct {
	Kind           string    `json:"kind"`
	SMTPHost       *string   `json:"smtp_host"`
	SMTPPort       *int      `json:"smtp_port"`
	SMTPUser       *string   `json:"smtp_user"`
	SMTPPassword   *string   `json:"smtp_password"`
	From           *string   `json:"from"`
	To             *[]string `json:"to"`
	Webhook        *string   `json:"webhook"`
	WebhookFormat  *string   `json:"webhook_format"`
	WebhookKeyword *string   `json:"webhook_keyword"`
	WebhookSecret  *string   `json:"webhook_secret"`
}

func (s *Server) handleAlertTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req alertTestReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 256<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != "mail" && kind != "webhook" {
		writeErr(w, http.StatusBadRequest, "kind 只支持 mail|webhook")
		return
	}
	if wait, ok := s.beginAlertTest(kind); !ok {
		secs := int(wait.Seconds()) + 1
		w.Header().Set("Retry-After", fmt.Sprint(secs))
		writeErr(w, http.StatusTooManyRequests,
			fmt.Sprintf("测试请求过于频繁：同一通道每 %d 秒只能测一次，请 %d 秒后再试",
				int(alertTestCooldown.Seconds()), secs))
		return
	}

	// 只读快照：网络调用期间不持有 settingsMu，避免把保存配置的请求一起堵住。
	s.settingsMu.Lock()
	cfg := *s.Cfg
	s.settingsMu.Unlock()

	var res report.ProbeResult
	detail := map[string]any{"kind": kind}
	switch kind {
	case "mail":
		host := cfg.Notify.SMTPHost
		if req.SMTPHost != nil {
			v, err := cleanHeaderValue(*req.SMTPHost, 255, "SMTP 主机", true)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			host = v
		}
		port := cfg.Notify.SMTPPort
		if req.SMTPPort != nil {
			if *req.SMTPPort < 0 || *req.SMTPPort > 65535 {
				writeErr(w, http.StatusBadRequest, "SMTP 端口必须在 0..65535（0 = 默认 587）")
				return
			}
			port = *req.SMTPPort
		}
		user := cfg.Notify.SMTPUser
		if req.SMTPUser != nil {
			v, err := cleanHeaderValue(*req.SMTPUser, 255, "SMTP 用户", false)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			user = v
		}
		from := cfg.Notify.From
		if req.From != nil {
			v, err := cleanHeaderValue(*req.From, 254, "发件人", false)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if v != "" && !strings.Contains(v, "@") {
				writeErr(w, http.StatusBadRequest, "发件人不是邮箱地址: "+v)
				return
			}
			from = v
		}
		to := cfg.Notify.To
		if req.To != nil {
			v, err := report.ParseRecipients(strings.Join(*req.To, ","))
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			to = v
		}
		password := cfg.Notify.SMTPPassword
		if req.SMTPPassword != nil && *req.SMTPPassword != "" {
			// 与保存逻辑同一套校验：不 trim、只挡换行与空字节。
			if len(*req.SMTPPassword) > 256 {
				writeErr(w, http.StatusBadRequest, "SMTP 密码过长（>256）")
				return
			}
			if strings.ContainsAny(*req.SMTPPassword, "\r\n\x00") {
				writeErr(w, http.StatusBadRequest, "SMTP 密码含换行或空字节")
				return
			}
			password = *req.SMTPPassword
		}
		res = report.ProbeMail(report.MailProbeOptions{
			Host: host, Port: port, User: user, Password: password, From: from, To: to,
			AllowPlainSMTP: cfg.Report.AllowPlainSMTP, Timeout: 15 * time.Second,
		})
	case "webhook":
		raw := cfg.Notify.Webhook
		if req.Webhook != nil && strings.TrimSpace(*req.Webhook) != "" {
			v, err := cleanWebhook(*req.Webhook)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			raw = v
		}
		format := cfg.Notify.WebhookFormat
		if req.WebhookFormat != nil {
			format = *req.WebhookFormat
		}
		format, err := report.NormalizeWebhookFormat(format)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		keyword := cfg.Notify.WebhookKeyword
		if req.WebhookKeyword != nil {
			keyword = strings.TrimSpace(*req.WebhookKeyword)
			if len(keyword) > 64 || strings.ContainsAny(keyword, "\r\n\x00") {
				writeErr(w, http.StatusBadRequest, "钉钉关键词非法（>64 或含换行）")
				return
			}
		}
		secret := cfg.Notify.WebhookSecret
		if req.WebhookSecret != nil {
			if len(*req.WebhookSecret) > 256 || strings.ContainsAny(*req.WebhookSecret, "\r\n\x00") {
				writeErr(w, http.StatusBadRequest, "钉钉加签密钥非法（>256 或含换行）")
				return
			}
			secret = *req.WebhookSecret
		}
		res = report.ProbeWebhook(report.WebhookProbeOptions{
			URL: raw, Format: format, Keyword: keyword, Secret: secret, Timeout: 10 * time.Second,
		})
		detail["webhook_format"] = format
		detail["webhook_keyword"] = keyword
		detail["webhook_secret_set"] = secret != ""
		detail["webhook_suggested_format"] = res.SuggestedFormat
	}

	detail["ok"] = res.OK
	detail["duration_ms"] = res.DurationMS
	detail["error_kind"] = res.ErrorKind
	detail["target"] = res.Target
	if kind == "mail" {
		detail["recipients"] = res.Recipients
		detail["starttls"] = res.StartTLS
		detail["authed"] = res.Authed
		detail["status"] = res.Status
	} else {
		detail["status_code"] = res.StatusCode
	}
	result := "ok"
	if !res.OK {
		result = "error"
	}
	s.Log.Append(audit.Entry{
		Actor: remoteActor(r), Action: "notify.test", Target: kind, Result: result, Detail: detail,
	})
	writeJSON(w, http.StatusOK, res)
}

// beginAlertTest 做同一通道的冷却判断；返回"还需等待多久"与是否放行。
func (s *Server) beginAlertTest(kind string) (time.Duration, bool) {
	s.alertTestMu.Lock()
	defer s.alertTestMu.Unlock()
	now := time.Now()
	if s.alertTestAt == nil {
		s.alertTestAt = map[string]time.Time{}
	}
	if last, ok := s.alertTestAt[kind]; ok {
		if wait := alertTestCooldown - now.Sub(last); wait > 0 {
			return wait, false
		}
	}
	s.alertTestAt[kind] = now
	return 0, true
}
