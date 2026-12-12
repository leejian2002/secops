// inherit_test.go 覆盖"报告接收人继承告警渠道"的判定：
// 留空 = 继承 notify.to；显式填写则覆盖，不影响另外两类报告。

package report

import (
	"strings"
	"testing"

	"secops/internal/config"
)

func cfgWithAlert(to []string) *config.Config {
	c := &config.Config{}
	c.Notify.To = to
	return c
}

func TestEffectiveRecipientsExplicitWins(t *testing.T) {
	cfg := cfgWithAlert([]string{"alert@example.com"})
	eff := EffectiveRecipients(cfg, Schedule{
		Channels: []string{ChanFile, ChanMail}, Recipients: []string{"daily@example.com"},
	})
	if eff.Inherited {
		t.Fatal("显式填了接收人就不该标记为继承")
	}
	if len(eff.Recipients) != 1 || eff.Recipients[0] != "daily@example.com" {
		t.Fatalf("应使用报告自己的接收人，实际 %v", eff.Recipients)
	}
}

func TestEffectiveRecipientsInheritsAlertList(t *testing.T) {
	cfg := cfgWithAlert([]string{"alert@example.com"})
	eff := EffectiveRecipients(cfg, Schedule{Channels: []string{ChanFile, ChanMail}})
	if !eff.Inherited {
		t.Fatal("接收人留空且勾了 mail，应标记为继承告警渠道接收人")
	}
	if len(eff.Recipients) != 1 || eff.Recipients[0] != "alert@example.com" {
		t.Fatalf("应继承 notify.to，实际 %v", eff.Recipients)
	}
}

func TestEffectiveRecipientsNoMailChannel(t *testing.T) {
	cfg := cfgWithAlert([]string{"alert@example.com"})
	eff := EffectiveRecipients(cfg, Schedule{Channels: []string{ChanFile, ChanWebhook}})
	if eff.Inherited || len(eff.Recipients) != 0 {
		t.Fatalf("没勾 mail 时不需要接收人，实际 %+v", eff)
	}
}

func TestEffectiveRecipientsBothEmpty(t *testing.T) {
	eff := EffectiveRecipients(cfgWithAlert(nil), Schedule{Channels: []string{ChanMail}})
	if eff.Inherited || len(eff.Recipients) != 0 {
		t.Fatalf("报告和告警都没填接收人时应为空，实际 %+v", eff)
	}
	if !strings.Contains(eff.Reason, "没有接收人") {
		t.Fatalf("应说明为什么没人可发，实际 %q", eff.Reason)
	}
}

func TestValidateAllowsEmptyRecipientsForMail(t *testing.T) {
	// 留空是合法的：运行时继承告警接收人，由 Warnings 提示"两边都空"。
	s := Schedule{Enabled: true, At: "08:30", Channels: []string{ChanFile, ChanMail}}
	if err := Validate(Daily, s); err != nil {
		t.Fatalf("启用 mail 且接收人留空应允许保存: %v", err)
	}
}

func TestWarningsWhenNothingToSend(t *testing.T) {
	cfg := cfgWithAlert(nil)
	cfg.Notify.SMTPHost = "smtp.example.com"
	cfg.Notify.From = "secops@example.com"
	w := Warnings(cfg, Daily, Schedule{Enabled: true, At: "08:30", Channels: []string{ChanFile, ChanMail}})
	joined := strings.Join(w, "；")
	if !strings.Contains(joined, "接收人") {
		t.Fatalf("两边都没接收人时要提示邮件发不出去，实际 %q", joined)
	}
}

func TestWarningsQuietWhenInherited(t *testing.T) {
	cfg := cfgWithAlert([]string{"alert@example.com"})
	cfg.Notify.SMTPHost = "smtp.example.com"
	cfg.Notify.From = "secops@example.com"
	w := Warnings(cfg, Daily, Schedule{Enabled: true, At: "08:30", Channels: []string{ChanFile, ChanMail}})
	if len(w) != 0 {
		t.Fatalf("能继承到接收人且 SMTP 齐全时不应有告警，实际 %v", w)
	}
}
