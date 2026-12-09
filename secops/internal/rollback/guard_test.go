package rollback

import (
	"path/filepath"
	"testing"
	"time"
)

func TestWatchOnceExpiredTriggersRollback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pending.json")
	p := Pending{
		Token:      NewToken(),
		SnapshotID: "snap-001",
		Table:      "secops",
		Deadline:   time.Now().Add(-1 * time.Second), // 已过期
	}
	if err := WritePending(path, p); err != nil {
		t.Fatal(err)
	}
	calls := 0
	var gotSnap string
	rb := func(snapshotID, table string) error {
		calls++
		gotSnap = snapshotID
		return nil
	}
	did, _, err := WatchOnce(path, rb)
	if err != nil {
		t.Fatal(err)
	}
	if !did || calls != 1 {
		t.Fatalf("过期待确认必须触发一次回滚: did=%v calls=%d", did, calls)
	}
	if gotSnap != "snap-001" {
		t.Fatalf("回滚快照错误: %s", gotSnap)
	}
	// 幂等：pending 已清除，再调用不应重复回滚
	did, _, _ = WatchOnce(path, rb)
	if did || calls != 1 {
		t.Fatalf("重复调度导致二次回滚: did=%v calls=%d", did, calls)
	}
}

func TestWatchOnceNotExpiredKeepsPending(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pending.json")
	if err := WritePending(path, Pending{Token: NewToken(), SnapshotID: "s", Deadline: time.Now().Add(30 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	did, _, err := WatchOnce(path, func(string, string) error { calls++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if did || calls != 0 {
		t.Fatalf("未过期时不应回滚: did=%v calls=%d", did, calls)
	}
	if _, ok, _ := ReadPending(path); !ok {
		t.Fatal("未过期时 pending 必须保留")
	}
}

func TestTokenIsUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		tok := NewToken()
		if len(tok) < 16 {
			t.Fatalf("令牌过短: %q", tok)
		}
		if seen[tok] {
			t.Fatal("令牌重复")
		}
		seen[tok] = true
	}
}
