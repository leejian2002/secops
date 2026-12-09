package scansched

import (
	"testing"
	"time"
)

func shanghai(t *testing.T) *time.Location {
	t.Helper()
	// 用固定时区，避免测试机没装 tzdata 时无法加载 Asia/Shanghai
	return time.FixedZone("CST", 8*3600)
}

func TestParse(t *testing.T) {
	good := []string{"03:30", "SUN 03:00", "mon 23:59", "7 00:00", "1 08:05"}
	for _, s := range good {
		if _, err := Parse(s); err != nil {
			t.Errorf("Parse(%q) 应成功: %v", s, err)
		}
	}
	bad := []string{"", "24:00", "12:60", "SUN", "FUN 03:00", "8 03:00", "SUN 3点"}
	for _, s := range bad {
		if _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) 应失败", s)
		}
	}
}

func TestLatestDaily(t *testing.T) {
	loc := shanghai(t)
	sp, err := Parse("03:30")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, loc)
	got := sp.Latest(now, loc)
	want := time.Date(2026, 12, 9, 3, 30, 0, 0, loc)
	if !got.Equal(want) {
		t.Fatalf("Latest = %v，期望 %v", got, want)
	}
	// 早于触发点时应回到昨天
	now = time.Date(2026, 12, 9, 1, 0, 0, 0, loc)
	got = sp.Latest(now, loc)
	want = time.Date(2026, 12, 8, 3, 30, 0, 0, loc)
	if !got.Equal(want) {
		t.Fatalf("Latest = %v，期望 %v", got, want)
	}
}

func TestLatestWeekly(t *testing.T) {
	loc := shanghai(t)
	sp, err := Parse("SUN 03:00")
	if err != nil {
		t.Fatal(err)
	}
	// 2026-12-09 是周三
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, loc)
	got := sp.Latest(now, loc)
	want := time.Date(2026, 12, 6, 3, 0, 0, 0, loc) // 上一个周日
	if !got.Equal(want) {
		t.Fatalf("Latest = %v，期望 %v", got, want)
	}
	next := sp.Next(now, loc)
	wantNext := time.Date(2026, 12, 13, 3, 0, 0, 0, loc)
	if !next.Equal(wantNext) {
		t.Fatalf("Next = %v，期望 %v", next, wantNext)
	}
}
