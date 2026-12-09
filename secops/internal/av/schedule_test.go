package av

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"secops/internal/config"
)

func fixedLoc() *time.Location { return time.FixedZone("CST", 8*3600) }

func TestScanStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := ScanStatePath(dir)
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, fixedLoc())
	st := ScanState{Version: 1, LastFull: now, LastIncremental: now.Add(-5 * time.Minute), LastHits: 3}
	if err := SaveScanState(p, st); err != nil {
		t.Fatal(err)
	}
	got, err := LoadScanState(p)
	if err != nil {
		t.Fatal(err)
	}
	if !got.LastFull.Equal(st.LastFull) || !got.LastIncremental.Equal(st.LastIncremental) || got.LastHits != 3 {
		t.Fatalf("游标往返不一致: %+v", got)
	}
	// 文件不存在时返回空状态而不是报错
	got, err = LoadScanState(filepath.Join(dir, "nope.json"))
	if err != nil || !got.LastFull.IsZero() {
		t.Fatalf("缺文件应返回空状态: %v %+v", err, got)
	}
}

func TestPlanDueFullWeekly(t *testing.T) {
	loc := fixedLoc()
	cfg := config.Default()
	cfg.AV.FullScanEnabled = true
	cfg.AV.FullScanAt = "SUN 03:00"
	cfg.AV.IncrementalEnabled = false

	// 2026-12-09 是周三，最近一次触发是 12-06 周日 03:00
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, loc)
	plan, err := PlanDue(cfg, ScanState{}, now, loc)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 12, 6, 3, 0, 0, 0, loc)
	if !plan.Full || !plan.FullTrigger.Equal(want) {
		t.Fatalf("应触发全盘 %v，实际 %+v", want, plan)
	}

	// 已成功跑过该触发点：不再触发
	st := ScanState{LastFull: want}
	plan, _ = PlanDue(cfg, st, now, loc)
	if plan.Full {
		t.Fatal("同一触发点不应重复全盘")
	}

	// 上次失败：30 分钟内退避
	st = ScanState{FullAttemptFor: want, FullAttemptAt: now.Add(-time.Minute)}
	plan, _ = PlanDue(cfg, st, now, loc)
	if plan.Full {
		t.Fatal("失败后 30 分钟内不应重试")
	}
	st.FullAttemptAt = now.Add(-31 * time.Minute)
	plan, _ = PlanDue(cfg, st, now, loc)
	if !plan.Full {
		t.Fatal("超过 30 分钟应允许重试")
	}
}

func TestPlanDueIncremental(t *testing.T) {
	loc := fixedLoc()
	cfg := config.Default()
	cfg.AV.FullScanEnabled = false
	cfg.AV.IncrementalEnabled = true
	cfg.AV.IncrementalMinutes = 10

	now := time.Date(2026, 12, 9, 10, 0, 0, 0, loc)
	plan, err := PlanDue(cfg, ScanState{}, now, loc)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Incremental {
		t.Fatal("首次没有游标时应跑一次增量")
	}
	if !plan.IncSince.Equal(now.Add(-10 * time.Minute)) {
		t.Fatalf("首次增量应从 now-10m 开始，实际 %v", plan.IncSince)
	}

	plan, _ = PlanDue(cfg, ScanState{LastIncremental: now.Add(-5 * time.Minute)}, now, loc)
	if plan.Incremental {
		t.Fatal("未到 10 分钟不应增量")
	}
	last := now.Add(-11 * time.Minute)
	plan, _ = PlanDue(cfg, ScanState{LastIncremental: last}, now, loc)
	if !plan.Incremental {
		t.Fatal("超过 10 分钟应增量")
	}
	if !plan.IncSince.Equal(last.Add(-2 * time.Minute)) {
		t.Fatalf("增量窗口应回退 2 分钟重叠，实际 %v", plan.IncSince)
	}
}

func TestPlanDueDisabled(t *testing.T) {
	cfg := config.Default()
	cfg.AV.Enabled = false
	plan, err := PlanDue(cfg, ScanState{}, time.Now(), fixedLoc())
	if err != nil || plan.Full || plan.Incremental {
		t.Fatalf("av.enabled=false 时不应有任何扫描: %+v %v", plan, err)
	}
}

func TestDatabaseDirOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SECOPS_CLAMAV_DB", dir)
	if got := DatabaseDir(); got != dir {
		t.Fatalf("DatabaseDir = %q，期望 %q", got, dir)
	}
	_ = os.RemoveAll(dir)
}
