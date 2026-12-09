// Package scansched 解析"定点扫描"的时间表达式。
//
// 只支持两种写法，刻意不接受完整 cron：
//
//	"03:30"       每天 03:30
//	"SUN 03:00"   每周日 03:00（MON..SUN，也接受 1..7，1=周一）
//
// 语法越小，凌晨三点出错的可能越小；与报告计划（internal/report）保持同一口径。
package scansched

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Spec 是一个已解析的扫描时间。
type Spec struct {
	Daily   bool
	Weekday time.Weekday // 仅 Weekly 有意义（time.Sunday=0）
	Hour    int
	Minute  int
}

// Parse 解析时间表达式。
func Parse(s string) (Spec, error) {
	f := strings.Fields(strings.TrimSpace(s))
	if len(f) == 0 || len(f) > 2 {
		return Spec{}, fmt.Errorf("时间格式应为 \"HH:MM\" 或 \"DOW HH:MM\"，实际 %q", s)
	}
	var sp Spec
	clock := f[len(f)-1]
	hh, mm, err := parseClock(clock)
	if err != nil {
		return Spec{}, err
	}
	sp.Hour, sp.Minute = hh, mm
	if len(f) == 1 {
		sp.Daily = true
		return sp, nil
	}
	wd, err := parseWeekday(f[0])
	if err != nil {
		return Spec{}, err
	}
	sp.Weekday = wd
	return sp, nil
}

func parseClock(s string) (int, int, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("时间应为 HH:MM，实际 %q", s)
	}
	hh, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || hh < 0 || hh > 23 {
		return 0, 0, fmt.Errorf("小时必须在 0..23，实际 %q", parts[0])
	}
	mm, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || mm < 0 || mm > 59 {
		return 0, 0, fmt.Errorf("分钟必须在 0..59，实际 %q", parts[1])
	}
	return hh, mm, nil
}

func parseWeekday(s string) (time.Weekday, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "MON", "1":
		return time.Monday, nil
	case "TUE", "2":
		return time.Tuesday, nil
	case "WED", "3":
		return time.Wednesday, nil
	case "THU", "4":
		return time.Thursday, nil
	case "FRI", "5":
		return time.Friday, nil
	case "SAT", "6":
		return time.Saturday, nil
	case "SUN", "7":
		return time.Sunday, nil
	}
	return time.Sunday, fmt.Errorf("星期必须是 MON..SUN 或 1..7（1=周一），实际 %q", s)
}

// Latest 返回不晚于 now 的最近一次触发时刻（含 now 当刻）。
func (s Spec) Latest(now time.Time, loc *time.Location) time.Time {
	if loc == nil {
		loc = time.Local
	}
	n := now.In(loc)
	t := time.Date(n.Year(), n.Month(), n.Day(), s.Hour, s.Minute, 0, 0, loc)
	if s.Daily {
		if t.After(n) {
			t = t.AddDate(0, 0, -1)
		}
		return t
	}
	delta := (int(n.Weekday()) - int(s.Weekday) + 7) % 7
	t = t.AddDate(0, 0, -delta)
	if t.After(n) {
		t = t.AddDate(0, 0, -7)
	}
	return t
}

// Next 返回严格晚于 now 的下一次触发时刻。
func (s Spec) Next(now time.Time, loc *time.Location) time.Time {
	t := s.Latest(now, loc)
	if s.Daily {
		return t.AddDate(0, 0, 1)
	}
	return t.AddDate(0, 0, 7)
}
