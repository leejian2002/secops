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
	if !eff.MailEnabled {
		t.Fatal("勾了 mail 通道时 MailEnabled 应为 true")
	}
	if len(eff.Recipients) != 1 || eff.Recipients[0] != "daily@example.com" {
		t.Fatalf("应使用报告自己的接收人，实际 %v", eff.Recipients)
	}
}

func TestEffectiveRecipientsInheritsAlertList(t *testing.T) {
	cfg := cfgWithAlert([]string{"alert@example.com"})
	eff := EffectiveRecipients(cfg, Schedule{Channels: []string{ChanFile, ChanMail}})
	if !eff.Inherited {
		t.Fatal("接收人留空应标记为继承告警渠道接收人")
	}
	if !eff.MailEnabled {
		t.Fatal("勾了 mail 通道时 MailEnabled 应为 true")
	}
	if len(eff.Recipients) != 1 || eff.Recipients[0] != "alert@example.com" {
		t.Fatalf("应继承 notify.to，实际 %v", eff.Recipients)
	}
}

// 没勾 mail 也要算出名单：界面要能显示"如果发会发给谁"，而不是只显示"（无）"。
func TestEffectiveRecipientsWithoutMailChannelStillResolves(t *testing.T) {
	cfg := cfgWithAlert([]string{"alert@example.com"})
	eff := EffectiveRecipients(cfg, Schedule{Channels: []string{ChanFile}})
	if eff.MailEnabled {
		t.Fatal("没勾 mail 时 MailEnabled 应为 false")
	}
	if !eff.Inherited || len(eff.Recipients) != 1 || eff.Recipients[0] != "alert@example.com" {
		t.Fatalf("没勾 mail 也应解析出继承名单，实际 %+v", eff)
	}
	if !strings.Contains(eff.Reason, "不会外发") {
		t.Fatalf("reason 要说明没勾邮件不会外发，实际 %q", eff.Reason)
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

func TestWarningsWhenMailChannelUnchecked(t *testing.T) {
	cfg := cfgWithAlert([]string{"alert@example.com"})
	cfg.Notify.SMTPHost = "smtp.example.com"
	w := Warnings(cfg, Daily, Schedule{Enabled: true, At: "08:30", Channels: []string{ChanFile}})
	joined := strings.Join(w, "；")
	if !strings.Contains(joined, "没勾「邮件」") {
		t.Fatalf("有名单但没勾邮件时要提示只落盘，实际 %q", joined)
	}
}

func TestHintsCoverDisabledAndChannelGaps(t *testing.T) {
	cfg := cfgWithAlert([]string{"alert@example.com"})
	cfg.Notify.SMTPHost = "smtp.example.com"
	cfg.Notify.Webhook = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=x"
	cfg.Notify.WebhookFormat = WebhookWeCom
	h := strings.Join(Hints(cfg, Daily, Schedule{Channels: []string{ChanFile}}), "；")
	for _, want := range []string{"未启用", "没勾「邮件」", "没勾「webhook」"} {
		if !strings.Contains(h, want) {
			t.Fatalf("提示应包含 %q，实际 %q", want, h)
		}
	}

	// 都勾齐且已启用：没有提示
	h2 := Hints(cfg, Daily, Schedule{Enabled: true, Channels: []string{ChanFile, ChanMail, ChanWebhook}})
	if len(h2) != 0 {
		t.Fatalf("配置一致时不应有提示，实际 %v", h2)
	}
}

func TestApplyDefaultsAddsMailWhenSMTPConfigured(t *testing.T) {
	cfg := cfgWithAlert([]string{"alert@example.com"})
	cfg.Notify.SMTPHost = "smtp.example.com"
	p := Defaults()
	p.Version = 1 // 模拟 0a72d1c 之前落盘的旧计划
	if !ApplyDefaults(cfg, &p) {
		t.Fatal("旧计划在 SMTP 可用时应发生一次升级")
	}
	if p.Version != planVersion {
		t.Fatalf("升级后版本应为 %d，实际 %d", planVersion, p.Version)
	}
	for _, k := range Kinds() {
		s := p.Get(k)
		if len(s.Channels) != 2 || s.Channels[0] != ChanFile || s.Channels[1] != ChanMail {
			t.Fatalf("%s 应默认补上 mail 通道，实际 %v", k, s.Channels)
		}
	}
}

func TestApplyDefaultsKeepsUserChoice(t *testing.T) {
	cfg := cfgWithAlert([]string{"alert@example.com"})
	cfg.Notify.SMTPHost = "smtp.example.com"

	// v2 计划：用户已经看到并保存过，即使只有落盘也不再自动加 mail
	p := Defaults()
	if ApplyDefaults(cfg, &p) {
		t.Fatal("v2 计划不应再被升级")
	}

	// v1 但显式填了接收人：说明用户已在关心这件事，不动
	old := Defaults()
	old.Version = 1
	old.Weekly = Schedule{At: "MON 08:30", Recipients: []string{"own@example.com"}, Channels: []string{ChanFile}}
	ApplyDefaults(cfg, &old)
	if len(old.Weekly.Channels) != 1 || old.Weekly.Channels[0] != ChanFile {
		t.Fatalf("显式填过接收人的计划不应被改，实际 %v", old.Weekly.Channels)
	}
}

func TestEnsureNewPlanDefaultsToMail(t *testing.T) {
	cfg := cfgWithAlert([]string{"alert@example.com"})
	cfg.Notify.SMTPHost = "smtp.example.com"
	plan, err := Ensure(cfg, PlanPath(t.TempDir()))
	if err != nil {
		t.Fatalf("Ensure 失败: %v", err)
	}
	for _, k := range Kinds() {
		s := plan.Get(k)
		if len(s.Channels) != 2 || s.Channels[1] != ChanMail {
			t.Fatalf("新装机器默认应带 mail 通道，实际 %s=%v", k, s.Channels)
		}
	}
}
