// Package report 生成"运行日报 / 周报 / 月报"，按计划发到接收人。
//
// 三条硬边界（与 secops 其它模块同源）：
//  1. 只读：生成报告不调用 apply、不碰内核、不改策略；统计口径全部来自本地状态文件与审计日志。
//  2. 不猜：调度计划坏了、通道没配、窗口算不出来，一律报错并留审计，不"尽力发一份"。
//  3. 计划与密码分离：config.json（人的声明，含 SMTP 凭据）永不被程序回写；
//     "发不发 / 发给谁 / 几点发"落在 <root>/report-plan.json，Web 改它，每次变更进审计。
package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"secops/internal/config"
)

// Kind 是报告类型。
type Kind string

const (
	Daily   Kind = "daily"
	Weekly  Kind = "weekly"
	Monthly Kind = "monthly"
)

// Kinds 按粒度从细到粗返回，供 CLI/Web 遍历。
func Kinds() []Kind { return []Kind{Daily, Weekly, Monthly} }

// ParseKind 解析报告类型（大小写不敏感）。
func ParseKind(s string) (Kind, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "daily", "day", "日报":
		return Daily, nil
	case "weekly", "week", "周报":
		return Weekly, nil
	case "monthly", "month", "月报":
		return Monthly, nil
	}
	return "", fmt.Errorf("未知报告类型 %q（可选 daily|weekly|monthly）", s)
}

// 投递通道。
const (
	ChanFile    = "file"    // 只落盘归档（默认，永不外发）
	ChanMail    = "mail"    // SMTP 发邮件给 recipients
	ChanWebhook = "webhook" // POST 摘要到 notify.webhook
)

// Schedule 是某一种报告的发送计划。
type Schedule struct {
	Enabled bool `json:"enabled"`
	// At 的格式按类型不同：
	//   daily   "08:30"
	//   weekly  "MON 08:30"（MON..SUN 或 1..7，1=周一）
	//   monthly "1 08:30"（1..28，刻意不允许 29-31，避免"2 月 30 日"这种排不出来的日子）
	At         string   `json:"at"`
	Recipients []string `json:"recipients"`
	Channels   []string `json:"channels"`
	Subject    string   `json:"subject,omitempty"`
	// IncludeNames 控制是否在报告里写出容器名/网桥名。默认 false：
	// 报告经常发到企业邮箱或群里，容器名往往就是业务名，属于不该随手外泄的信息。
	IncludeNames bool `json:"include_names"`
}

// Plan 是 report-plan.json 的内容。
type Plan struct {
	Version   int       `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
	Daily     Schedule  `json:"daily"`
	Weekly    Schedule  `json:"weekly"`
	Monthly   Schedule  `json:"monthly"`
}

// PlanPath 返回调度计划的路径（放在数据根，而不是 /etc：它属于运行期可变配置）。
func PlanPath(stateDir string) string { return filepath.Join(stateDir, "report-plan.json") }

// StatePath 返回"上次发送到哪一期"的状态文件路径（daemon 重启后防重复发送）。
func StatePath(stateDir string) string { return filepath.Join(stateDir, "report-state.json") }

// ArchiveDir 返回报告归档目录。
func ArchiveDir(root string) string { return filepath.Join(root, "reports") }

// planVersion 是 report-plan.json 的格式版本。
//
// v2：默认通道跟随告警渠道——配了 SMTP 就默认也勾上 mail，并把接收人留空视为"继承 notify.to"。
// 升级只在 v1 时期的"只有落盘、没填接收人"的计划上做一次；用户显式改过的计划不再动。
const planVersion = 2

// Defaults 给出出厂计划：三种报告都"生成但不外发"，时间取运维最常看的点。
// 刻意默认关闭发送：发给谁是安全决策，必须由人在 Web 上点一次。
func Defaults() Plan {
	return Plan{
		Version: planVersion,
		Daily: Schedule{
			Enabled:  false,
			At:       "08:30",
			Channels: []string{ChanFile},
		},
		Weekly: Schedule{
			Enabled:  false,
			At:       "MON 08:30",
			Channels: []string{ChanFile},
		},
		Monthly: Schedule{
			Enabled:  false,
			At:       "1 08:30",
			Channels: []string{ChanFile},
		},
	}
}

// Load 读取调度计划；文件不存在时返回默认计划（不落盘）。
func Load(path string) (Plan, error) {
	p := Defaults()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return p, nil
		}
		return p, err
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, fmt.Errorf("调度计划解析失败 %s: %w", path, err)
	}
	return normalizePlan(p), nil
}

// Save 原子写调度计划（先写临时文件再 rename，避免半截 JSON）。
func Save(path string, p Plan) error {
	p = normalizePlan(p)
	p.Version = planVersion
	p.UpdatedAt = time.Now()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Ensure 读取计划并完成一次性默认化：告警渠道配了 SMTP 时，默认通道带上 mail。
//
// 目的：SMTP 都配好了却还要人再勾一次"邮件"，经常被忽略，导致以为在发、其实只落盘。
// 只升级 v1（"只有落盘、没填接收人"）的计划；用户显式选择（v2）永不改动。
// 计划文件还不存在时只返回带默认通道的内存计划，不落盘。
func Ensure(cfg *config.Config, path string) (Plan, error) {
	plan, err := Load(path)
	if err != nil {
		return plan, err
	}
	if plan.UpdatedAt.IsZero() {
		if smtpReady(cfg) {
			for _, k := range Kinds() {
				s := plan.Get(k)
				if onlyFile(s.Channels) && len(s.Recipients) == 0 {
					s.Channels = []string{ChanFile, ChanMail}
					plan.Set(k, s)
				}
			}
		}
		return plan, nil
	}
	if ApplyDefaults(cfg, &plan) {
		if err := Save(path, plan); err != nil {
			return plan, fmt.Errorf("调度计划升级失败: %w", err)
		}
		// Save 内部会写新的 updated_at；这里同步给返回值，否则状态页显示的还是旧时间。
		plan.UpdatedAt = time.Now()
	}
	return plan, nil
}

// ApplyDefaults 把 v1 计划升级到 v2 的默认通道；返回是否有变更（需要回写）。
func ApplyDefaults(cfg *config.Config, p *Plan) bool {
	if p == nil || p.Version >= planVersion || !smtpReady(cfg) {
		return false
	}
	for _, k := range Kinds() {
		s := p.Get(k)
		if onlyFile(s.Channels) && len(s.Recipients) == 0 {
			s.Channels = []string{ChanFile, ChanMail}
			p.Set(k, s)
		}
	}
	p.Version = planVersion
	return true
}

func smtpReady(cfg *config.Config) bool {
	return cfg != nil && strings.TrimSpace(cfg.Notify.SMTPHost) != ""
}

func onlyFile(chs []string) bool {
	return len(chs) == 1 && chs[0] == ChanFile
}

// normalizePlan 补齐缺省值（老版本文件、手写 JSON 都可能缺字段）。
func normalizePlan(p Plan) Plan {
	d := Defaults()
	if p.Version == 0 {
		p.Version = 1
	}
	for _, k := range Kinds() {
		s := p.Get(k)
		def := d.Get(k)
		if s.At == "" {
			s.At = def.At
		}
		if len(s.Channels) == 0 {
			s.Channels = def.Channels
		}
		if s.Recipients == nil {
			s.Recipients = []string{}
		}
		s.Channels = normalizeChannels(s.Channels)
		s.Recipients = dedupRecipients(s.Recipients)
		s.At = strings.TrimSpace(s.At)
		if k == Weekly || k == Monthly {
			s.At = strings.ToUpper(s.At)
		}
		p.Set(k, s)
	}
	return p
}

// Get 取某一类计划。
func (p Plan) Get(k Kind) Schedule {
	switch k {
	case Daily:
		return p.Daily
	case Weekly:
		return p.Weekly
	case Monthly:
		return p.Monthly
	}
	return Schedule{}
}

// Set 写某一类计划。
func (p *Plan) Set(k Kind, s Schedule) {
	switch k {
	case Daily:
		p.Daily = s
	case Weekly:
		p.Weekly = s
	case Monthly:
		p.Monthly = s
	}
}

// ParseRecipients 把"逗号/分号/换行分隔"的输入拆成去重的邮箱列表。
//
// 只接受邮箱：手机号/IM 账号需要额外通道与凭据，本版不假装支持。
func ParseRecipients(raw string) ([]string, error) {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	})
	var out []string
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if err := ValidateRecipient(f); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	out = dedupRecipients(out)
	if len(out) > MaxRecipients {
		return nil, fmt.Errorf("接收人过多（%d > %d）：报告是巡检信息，不是群发营销", len(out), MaxRecipients)
	}
	return out, nil
}

// MaxRecipients 是单份报告的接收人上限：防止把 SMTP 配额打爆、也防止误把全公司邮箱粘进来。
const MaxRecipients = 50

// ValidateRecipient 校验单个邮箱（宽松校验，只挡明显错误与换行注入）。
func ValidateRecipient(s string) error {
	if len(s) < 3 || len(s) > 254 {
		return fmt.Errorf("接收人长度非法: %q", s)
	}
	if strings.ContainsAny(s, "\r\n\t <>\"") {
		return fmt.Errorf("接收人含非法字符（防头部注入）: %q", s)
	}
	at := strings.LastIndex(s, "@")
	if at <= 0 || at == len(s)-1 {
		return fmt.Errorf("接收人不是邮箱地址: %q（本版只支持邮箱）", s)
	}
	if !strings.Contains(s[at+1:], ".") {
		return fmt.Errorf("接收人域名不像邮箱域: %q", s)
	}
	return nil
}

func dedupRecipients(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		low := strings.ToLower(s)
		if seen[low] {
			continue
		}
		seen[low] = true
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func normalizeChannels(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, c := range in {
		c = strings.ToLower(strings.TrimSpace(c))
		switch c {
		case ChanFile, ChanMail, ChanWebhook:
		default:
			continue
		}
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	if len(out) == 0 {
		out = []string{ChanFile}
	}
	return out
}

// Effective 是"这份报告会发给谁"的只读视图。
//
// 接收人留空 = 继承告警渠道的收件人（notify.to）：日报/周报/月报和病毒告警
// 通常发给同一批人，让运维只维护一份名单；某一类报告想发给别人，就在那类报告
// 里显式填接收人覆盖。
type Effective struct {
	Recipients []string `json:"recipients"`
	Inherited  bool     `json:"inherited"`
	// MailEnabled 表示这份计划勾了 mail 通道。接收人可能已经解析出来（用于界面回显），
	// 但没勾 mail 时不会真的外发——界面必须把这两件事同时说清楚。
	MailEnabled bool `json:"mail_enabled"`
	// Reason 说明为什么是这些人（继承/显式/没有）。
	Reason string `json:"reason"`
}

// EffectiveRecipients 解析接收人：显式填写优先，留空则继承 notify.to。
//
// 与通道无关：即使没勾 mail，也要算出"如果发会发给谁"，否则界面只能显示"（无）"，
// 运维无法判断名单是否正确。是否真的外发由 MailEnabled 表示。
func EffectiveRecipients(cfg *config.Config, s Schedule) Effective {
	mailOn := false
	for _, c := range s.Channels {
		if c == ChanMail {
			mailOn = true
			break
		}
	}
	if len(s.Recipients) > 0 {
		reason := "报告里显式填写"
		if !mailOn {
			reason += "；当前未勾「邮件」通道，不会外发"
		}
		return Effective{Recipients: s.Recipients, MailEnabled: mailOn, Reason: reason}
	}
	if cfg != nil && len(cfg.Notify.To) > 0 {
		reason := "留空，继承告警渠道接收人（notify.to）"
		if !mailOn {
			reason += "；当前未勾「邮件」通道，不会外发"
		}
		return Effective{Recipients: cfg.Notify.To, Inherited: true, MailEnabled: mailOn, Reason: reason}
	}
	return Effective{Recipients: []string{}, MailEnabled: mailOn, Reason: "报告和告警渠道都没有接收人"}
}

// Warnings 返回"计划本身合法，但按当前配置发不出去"的问题。
//
// 刻意不在保存时拒绝：运维常常先填接收人、后配 SMTP。这里如实告诉前端
// "现在点发送会失败/会只落盘"，而不是假装保存成功。
func Warnings(cfg *config.Config, k Kind, s Schedule) []string {
	var w []string
	eff := EffectiveRecipients(cfg, s)
	if !s.Enabled {
		return w
	}
	// 有名单却没勾邮件：典型是"以为在发、其实只落盘"，必须明说。
	if !eff.MailEnabled && len(eff.Recipients) > 0 {
		w = append(w, string(k)+"：接收人是 "+strings.Join(eff.Recipients, "、")+
			"，但没勾「邮件」通道 → 只会落盘归档，不会发邮件")
	}
	for _, c := range s.Channels {
		switch c {
		case ChanMail:
			if cfg.Notify.SMTPHost == "" {
				w = append(w, string(k)+"：mail 通道缺 notify.smtp_host → 邮件发不出去")
			}
			if len(eff.Recipients) == 0 {
				w = append(w, string(k)+"：接收人留空，且告警渠道也没配接收人 → 邮件发不出去；请填接收人或先配好告警渠道")
			}
			if strings.TrimSpace(cfg.Notify.From) == "" && strings.TrimSpace(cfg.Notify.SMTPUser) == "" {
				w = append(w, string(k)+"：缺发件人（notify.from 或 notify.smtp_user）→ 邮件发不出去")
			}
			if cfg.Notify.SMTPPort == 25 && !cfg.Report.AllowPlainSMTP {
				w = append(w, string(k)+"：SMTP 端口 25 是明文投递，需显式打开 report.allow_plain_smtp，否则拒绝发送")
			}
		case ChanWebhook:
			if cfg.Notify.Webhook == "" {
				w = append(w, string(k)+"：webhook 通道缺 notify.webhook → 推送发不出去")
			}
		}
	}
	return w
}

// Hints 返回"计划本身能用，但按当前开关/勾选可能不是你以为的结果"的提示。
//
// 与 Warnings 的分工：Warnings 是"勾了却发不出去"（必须修），
// Hints 是"没勾/没启用，所以不会像你想的那样发"（告知即可）。
func Hints(cfg *config.Config, k Kind, s Schedule) []string {
	var h []string
	if !s.Enabled {
		h = append(h, string(k)+" 未启用：不会按计划自动发送；需要时点「立即发送」手工生成")
	}
	hasMail, hasHook := false, false
	for _, c := range s.Channels {
		switch c {
		case ChanMail:
			hasMail = true
		case ChanWebhook:
			hasHook = true
		}
	}
	if !hasMail && smtpReady(cfg) && len(cfg.Notify.To) > 0 {
		h = append(h, string(k)+" 没勾「邮件」→ 不会发邮件（告警渠道已配好 SMTP 和接收人）")
	}
	if !hasHook && strings.TrimSpace(cfg.Notify.Webhook) != "" {
		format, _ := NormalizeWebhookFormat(cfg.Notify.WebhookFormat)
		h = append(h, string(k)+" 没勾「webhook」→ 不会推送到群里（告警渠道已配 "+WebhookFormatLabel(format)+"）")
	}
	return h
}

// ---------- 时间窗与触发点 ----------

// Window 是一份报告覆盖的时间段。
type Window struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	// Key 是窗口的稳定标识，用于"这一期发过没有"的幂等判断
	Key   string `json:"key"`
	Label string `json:"label"`
}

// Loc 返回配置里的时区；非法时退回本地时区（配置校验已挡，这里只做兜底）。
func Loc(cfg *config.Config) *time.Location {
	if cfg != nil && cfg.Report.Timezone != "" {
		if l, err := time.LoadLocation(cfg.Report.Timezone); err == nil {
			return l
		}
	}
	return time.Local
}

// WindowOf 根据"本次触发时刻"算出应覆盖的窗口。
//
//	daily   前一日 00:00 → 当日 00:00
//	weekly  上一个同一星期几 00:00 → 本次 00:00（默认即上周一→本周一）
//	monthly 上一个"日 DD" 00:00 → 本次"日 DD" 00:00（DD=1 时正好是一个自然月）
func WindowOf(k Kind, trigger time.Time, loc *time.Location) Window {
	t := trigger.In(loc)
	end := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
	var start time.Time
	switch k {
	case Weekly:
		start = end.AddDate(0, 0, -7)
	case Monthly:
		start = end.AddDate(0, -1, 0)
	default:
		start = end.AddDate(0, 0, -1)
	}
	key, label := windowKey(k, start, end, loc)
	return Window{Start: start, End: end, Key: key, Label: label}
}

// windowKey 用"窗口起始日"做 Key，而不是 ISO 周号。
//
// 原因：weekly 的 At 允许任意星期几（例如 FRI 18:00），窗口是"上次同一触发点 → 本次"，
// 并不等于自然周。硬标成 W47 会让 11-13~11-20 这种窗口看起来像 11-16~11-22，属于
// 报告里最不该有的"看起来对、实际错一位"。
func windowKey(k Kind, start, end time.Time, loc *time.Location) (string, string) {
	s, e := start.In(loc), end.In(loc)
	lastDay := e.AddDate(0, 0, -1)
	switch k {
	case Weekly:
		return s.Format("2006-01-02"),
			fmt.Sprintf("%s ~ %s（%d 天）", s.Format("2006-01-02"), lastDay.Format("2006-01-02"), int(e.Sub(s).Hours()/24))
	case Monthly:
		return s.Format("2006-01"),
			fmt.Sprintf("%s（%s~%s）", s.Format("2006-01"), s.Format("2006-01-02"), lastDay.Format("2006-01-02"))
	default:
		return s.Format("2006-01-02"), s.Format("2006-01-02") + "（前一日）"
	}
}

// NextTrigger 返回 <= now 的最近一个计划触发点。
func NextTrigger(k Kind, s Schedule, now time.Time, loc *time.Location) (time.Time, error) {
	hm, dow, dom, err := parseAt(k, s.At)
	if err != nil {
		return time.Time{}, err
	}
	cur := now.In(loc)
	today := time.Date(cur.Year(), cur.Month(), cur.Day(), hm.hour, hm.minute, 0, 0, loc)
	switch k {
	case Weekly:
		back := (int(today.Weekday()) - dow + 7) % 7
		cand := today.AddDate(0, 0, -back)
		if cand.After(cur) {
			cand = cand.AddDate(0, 0, -7)
		}
		return cand, nil
	case Monthly:
		cand := time.Date(cur.Year(), cur.Month(), dom, hm.hour, hm.minute, 0, 0, loc)
		if cand.After(cur) {
			cand = time.Date(cur.Year(), cur.Month()-1, dom, hm.hour, hm.minute, 0, 0, loc)
		}
		return cand, nil
	default:
		if today.After(cur) {
			today = today.AddDate(0, 0, -1)
		}
		return today, nil
	}
}

type hm struct{ hour, minute int }

func parseAt(k Kind, at string) (hm, int, int, error) {
	at = strings.TrimSpace(strings.ToUpper(at))
	if k == Daily || k == Weekly || k == Monthly {
		parts := strings.Fields(at)
		var dayPart, clock string
		switch len(parts) {
		case 1:
			clock = parts[0]
			if k != Daily {
				return hm{}, 0, 0, fmt.Errorf("%s 的时间必须带日期部分（例如 %q）", k, defaultAt(k))
			}
		case 2:
			dayPart, clock = parts[0], parts[1]
			if k == Daily {
				return hm{}, 0, 0, fmt.Errorf("daily 的时间只能是 HH:MM（不能带星期/日期）")
			}
		default:
			return hm{}, 0, 0, fmt.Errorf("时间格式错误 %q（应为 %q）", at, defaultAt(k))
		}
		h, m, err := parseClock(clock)
		if err != nil {
			return hm{}, 0, 0, err
		}
		switch k {
		case Weekly:
			d, err := parseDOW(dayPart)
			if err != nil {
				return hm{}, 0, 0, err
			}
			return hm{h, m}, d, 0, nil
		case Monthly:
			n, err := strconv.Atoi(dayPart)
			if err != nil || n < 1 || n > 28 {
				return hm{}, 0, 0, fmt.Errorf("monthly 的日期必须是 1..28（29-31 在 2 月排不出来）: %q", dayPart)
			}
			return hm{h, m}, 0, n, nil
		default:
			return hm{h, m}, 0, 0, nil
		}
	}
	return hm{}, 0, 0, fmt.Errorf("未知报告类型")
}

func defaultAt(k Kind) string {
	switch k {
	case Weekly:
		return "MON 08:30"
	case Monthly:
		return "1 08:30"
	}
	return "08:30"
}

func parseClock(s string) (int, int, error) {
	hh, mm, ok := strings.Cut(s, ":")
	if !ok {
		return 0, 0, fmt.Errorf("时间应为 HH:MM: %q", s)
	}
	h, err1 := strconv.Atoi(hh)
	m, err2 := strconv.Atoi(mm)
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, 0, fmt.Errorf("时间应为 00:00..23:59: %q", s)
	}
	return h, m, nil
}

func parseDOW(s string) (int, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "MON", "1":
		return 1, nil
	case "TUE", "2":
		return 2, nil
	case "WED", "3":
		return 3, nil
	case "THU", "4":
		return 4, nil
	case "FRI", "5":
		return 5, nil
	case "SAT", "6":
		return 6, nil
	case "SUN", "7", "0":
		return 0, nil
	}
	return 0, fmt.Errorf("weekly 的星期必须是 MON..SUN 或 1..7（1=周一）: %q", s)
}

// Validate 校验一条计划（保存前调用）。
func Validate(k Kind, s Schedule) error {
	if s.At == "" {
		return fmt.Errorf("%s 缺少发送时间", k)
	}
	if _, _, _, err := parseAt(k, s.At); err != nil {
		return err
	}
	for _, r := range s.Recipients {
		if err := ValidateRecipient(r); err != nil {
			return err
		}
	}
	if len(s.Recipients) > MaxRecipients {
		return fmt.Errorf("%s 接收人过多（>%d）", k, MaxRecipients)
	}
	if s.Enabled {
		if len(s.Channels) == 0 {
			return fmt.Errorf("%s 已启用但没有投递通道", k)
		}
		// 接收人留空是合法的：运行时会继承告警渠道的收件人（EffectiveRecipients）。
		// 真的一个人都没有时，Warnings 会明确提示"邮件发不出去"，而不是保存时就拦下。
	}
	for _, c := range s.Channels {
		switch c {
		case ChanFile, ChanMail, ChanWebhook:
		default:
			return fmt.Errorf("%s 通道非法: %q（可选 file|mail|webhook）", k, c)
		}
	}
	return nil
}

// ---------- 发送状态 ----------

// LastRun 记录某一类报告最近一次发送。
type LastRun struct {
	WindowKey   string            `json:"window_key"`
	TriggerAt   time.Time         `json:"trigger_at"`
	SentAt      time.Time         `json:"sent_at"`
	Result      string            `json:"result"` // ok|partial|error|skipped
	Error       string            `json:"error,omitempty"`
	Files       []string          `json:"files,omitempty"`
	Channels    map[string]string `json:"channels,omitempty"`
	Recipients  int               `json:"recipients"`
	TriggerKind string            `json:"trigger"` // schedule|manual|cli|web
	// Tries 记录"同一期重试了几次"，到 3 次就停，避免通道故障时无限重试
	Tries int `json:"tries,omitempty"`
}

// State 是 report-state.json 的内容。
type State struct {
	Version int                `json:"version"`
	Last    map[string]LastRun `json:"last"`
}

// LoadState 读取发送状态；文件不存在返回空状态。
func LoadState(path string) (State, error) {
	st := State{Version: 1, Last: map[string]LastRun{}}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("发送状态解析失败 %s: %w", path, err)
	}
	if st.Last == nil {
		st.Last = map[string]LastRun{}
	}
	return st, nil
}

// SaveState 原子写发送状态。
func SaveState(path string, st State) error {
	st.Version = 1
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
