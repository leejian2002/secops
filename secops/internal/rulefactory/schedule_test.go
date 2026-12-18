package rulefactory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"secops/internal/scansched"
)

// writeScheduleState 将调度状态写入文件。
func writeScheduleState(t *testing.T, path string, st scheduleState) {
	t.Helper()
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestScheduleIdempotent 验证 shouldRun 的幂等去重：同一触发点只执行一次。
func TestScheduleIdempotent(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "ai-schedule-state.json")
	spec, err := scansched.Parse("03:30")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	trigger := spec.Latest(now, time.UTC) // 当日 03:30

	// 场景 1：无 state 文件 → 首次运行，应触发
	if !shouldRun(statePath, spec, now) {
		t.Fatal("无 state 文件时应返回 true（首次运行）")
	}

	// 场景 2：LastRun 早于今日触发点 → 应触发
	writeScheduleState(t, statePath, scheduleState{LastRun: trigger.AddDate(0, 0, -1).Format(time.RFC3339)})
	if !shouldRun(statePath, spec, now) {
		t.Fatal("LastRun 早于今日触发点时应返回 true")
	}

	// 场景 3：LastRun 等于今日触发点 → 已执行过，不应再触发（幂等核心）
	writeScheduleState(t, statePath, scheduleState{LastRun: trigger.Format(time.RFC3339)})
	if shouldRun(statePath, spec, now) {
		t.Fatal("LastRun 等于今日触发点时应返回 false（幂等去重）")
	}

	// 场景 4：LastRun 晚于今日触发点 → 不应触发
	writeScheduleState(t, statePath, scheduleState{LastRun: trigger.Add(time.Hour).Format(time.RFC3339)})
	if shouldRun(statePath, spec, now) {
		t.Fatal("LastRun 晚于今日触发点时应返回 false")
	}
}

// TestScheduleIdempotentWeekly 验证每周调度的幂等去重。
func TestScheduleIdempotentWeekly(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "ai-schedule-state.json")
	spec, err := scansched.Parse("MON 09:00")
	if err != nil {
		t.Fatal(err)
	}
	// 找一个 Monday 10:00 之后的时间点，Latest 应返回本周 Monday 09:00。
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC) // 2026-12-21 是周一
	if now.Weekday() != time.Monday {
		t.Fatalf("测试时间应为周一，实际 %s", now.Weekday())
	}
	trigger := spec.Latest(now, time.UTC)
	if trigger.Hour() != 9 || trigger.Minute() != 0 {
		t.Fatalf("Latest 应返回 09:00，实际 %s", trigger.Format(time.RFC3339))
	}

	// 场景 1：LastRun 是上周触发点 → 应触发
	writeScheduleState(t, statePath, scheduleState{LastRun: trigger.AddDate(0, 0, -7).Format(time.RFC3339)})
	if !shouldRun(statePath, spec, now) {
		t.Fatal("LastRun 早于本周触发点时应返回 true")
	}

	// 场景 2：LastRun 等于本周触发点 → 已执行，不应触发
	writeScheduleState(t, statePath, scheduleState{LastRun: trigger.Format(time.RFC3339)})
	if shouldRun(statePath, spec, now) {
		t.Fatal("LastRun 等于本周触发点时应返回 false")
	}
}
