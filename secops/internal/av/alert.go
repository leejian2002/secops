// alert.go 负责"发现病毒立刻告警"。
//
// 复用 report 包已经验证过的 SMTP（强制 STARTTLS）与 webhook 投递实现，
// 不另写一套网络代码；告警失败只记录，不影响隔离/删除本身。
package av

import (
	"fmt"
	"os"
	"strings"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/report"
)

// AlertChannels 返回本次应使用的告警通道。
//
// 显式配置了 av.alert_channels 就按配置走（缺通道会如实报错）；
// 留空则只选已经配置好传输的通道，避免"每天报通道没配"的噪声。
func AlertChannels(cfg *config.Config) []string {
	if len(cfg.AV.AlertChannels) > 0 {
		seen := map[string]bool{}
		var out []string
		for _, ch := range cfg.AV.AlertChannels {
			if ch != "mail" && ch != "webhook" {
				continue
			}
			if !seen[ch] {
				seen[ch] = true
				out = append(out, ch)
			}
		}
		return out
	}
	var out []string
	if strings.TrimSpace(cfg.Notify.Webhook) != "" {
		out = append(out, "webhook")
	}
	if strings.TrimSpace(cfg.Notify.SMTPHost) != "" && len(cfg.Notify.To) > 0 {
		out = append(out, "mail")
	}
	return out
}

// AlertBody 生成告警正文（Markdown，最多列 50 条命中，避免邮件被网关截断）。
func AlertBody(host, trigger string, rep ScanReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# secops 病毒告警\n\n")
	fmt.Fprintf(&b, "- 主机: %s\n", host)
	fmt.Fprintf(&b, "- 触发: %s（扫描模式 %s）\n", trigger, rep.Mode)
	fmt.Fprintf(&b, "- 时间: %s\n", rep.FinishedAt.Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintf(&b, "- 命中: %d 个文件；已隔离 %d，已删除 %d\n\n",
		len(rep.Hits), len(rep.Disposition.Findings), len(rep.Disposition.Deleted))

	limit := len(rep.Disposition.Handled)
	if limit > 50 {
		limit = 50
	}
	if limit > 0 {
		b.WriteString("| 文件 | 签名 | 处置 |\n|---|---|---|\n")
		for _, h := range rep.Disposition.Handled[:limit] {
			act := h.Action
			if h.ID != "" {
				act += "（" + h.ID + "）"
			}
			if h.Error != "" {
				act += " 失败: " + h.Error
			}
			fmt.Fprintf(&b, "| %s | %s | %s |\n", h.Path, h.Signature, act)
		}
		if len(rep.Disposition.Handled) > limit {
			fmt.Fprintf(&b, "\n（其余 %d 条见审计日志 av.detect）\n", len(rep.Disposition.Handled)-limit)
		}
	}
	if len(rep.Errors) > 0 {
		fmt.Fprintf(&b, "\n扫描提示/错误（前 5 条）：\n")
		for i, e := range rep.Errors {
			if i >= 5 {
				break
			}
			fmt.Fprintf(&b, "- %s\n", e)
		}
	}
	b.WriteString("\n---\n由 secops 自动发送；隔离文件可用 `secops av list` 查看，还原用 `secops av restore <id>`。\n")
	return b.String()
}

// SendAlert 通过已配置通道发送一条告警。
func SendAlert(cfg *config.Config, subject, body string) (map[string]string, error) {
	chs := AlertChannels(cfg)
	if len(chs) == 0 {
		return nil, fmt.Errorf("未配置告警通道（av.alert_channels / notify.webhook / notify.smtp_host+to 均为空）")
	}
	res := report.Deliver(cfg,
		report.Schedule{Channels: chs, Recipients: cfg.Notify.To},
		report.Delivery{Kind: report.Kind("alert"), Subject: subject, Markdown: body})
	if res.Result == "error" {
		return res.Channels, fmt.Errorf("%s", res.Error)
	}
	return res.Channels, nil
}

// Alert 在有命中时发送一次即时告警，并写审计。返回 nil,nil 表示没有命中。
func Alert(cfg *config.Config, lg *audit.Log, actor, trigger string, rep ScanReport) (map[string]string, error) {
	if len(rep.Hits) == 0 {
		return nil, nil
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown"
	}
	subject := fmt.Sprintf("[secops] 病毒告警：%s 命中 %d 个文件", host, len(rep.Hits))
	body := AlertBody(host, trigger, rep)
	channels, err := SendAlert(cfg, subject, body)

	detail := map[string]any{"hits": len(rep.Hits), "mode": rep.Mode, "channels": channels}
	if err != nil {
		detail["error"] = err.Error()
	}
	if lg != nil {
		result := "ok"
		if err != nil {
			result = "error"
		}
		lg.Append(audit.Entry{Actor: actor, Action: "av.alert", Target: trigger, Result: result, Detail: detail})
	}
	return channels, err
}
