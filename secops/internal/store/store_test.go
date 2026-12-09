package store

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"
)

func testState() *State {
	at := time.Date(2026, 12, 9, 8, 30, 0, 0, time.UTC)
	return &State{
		Version: 1,
		Feeds: map[string]FeedState{
			"drop": {
				URL: "https://example.test/drop.txt", License: "CC0",
				ETag: `"abc"`, Shasum: "deadbeef", Count: 3, UpdatedAt: at,
				LastError: "", Entries: []string{"1.1.1.0/24", "2.2.2.2/32", "2606:4700::/32"},
			},
			"empty": {URL: "https://example.test/empty.txt", Count: 0, UpdatedAt: at},
		},
		Geo: map[string]GeoState{
			"cn": {Key: "cn", Mode: "deny-only", Source: "DB-IP City Lite", BuiltAt: at,
				Entries: []string{"1.0.1.0/24", "2400:3200::/32"}},
		},
		Apply: &ApplyRecord{
			SnapshotID: "20261209T083000Z-abc", Table: "secops",
			At: at, Counts: map[string]int{"allow": 2, "deny": 5},
		},
	}
}

func TestLoadMissingReturnsEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.db")
	st, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != 1 || st.Feeds == nil || st.Geo == nil || st.Apply != nil {
		t.Fatalf("空状态不对: %+v", st)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("只读 Load 不应创建数据库: %v", err)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.db")
	want := testState()
	if err := want.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("往返不一致\nwant: %#v\ngot:  %#v", want, got)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("状态库权限应为 0600，实际 %o", perm)
		}
	}
}

func TestSaveReplacesWholeState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.db")
	if err := testState().Save(path); err != nil {
		t.Fatal(err)
	}
	next := &State{Version: 1, Feeds: map[string]FeedState{
		"only": {URL: "https://example.test/only.txt", Count: 1},
	}, Geo: map[string]GeoState{}}
	if err := next.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Feeds) != 1 || got.Feeds["only"].Count != 1 {
		t.Fatalf("整体替换失败: %+v", got.Feeds)
	}
	if len(got.Geo) != 0 || got.Apply != nil {
		t.Fatalf("旧 geo/apply 应被清掉: %+v", got)
	}
}

func TestMigrateLegacyJSON(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "state.json")
	raw := `{
  "version": 1,
  "feeds": {
    "drop": {"url":"https://example.test/drop.txt","license":"CC0","count":2,
      "updated_at":"2026-12-09T08:30:00Z","entries":["1.1.1.0/24","2606:4700::/32"]}
  },
  "geo": {
    "cn": {"key":"cn","mode":"deny-only","source":"DB-IP","built_at":"2026-12-09T08:30:00Z",
      "entries":["1.0.1.0/24"]}
  },
  "apply": {"snapshot_id":"snap-1","table":"secops","at":"2026-12-09T08:30:00Z",
    "counts":{"deny":2}}
}`
	if err := os.WriteFile(legacy, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.db")
	st, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Feeds["drop"].Count != 2 || len(st.Feeds["drop"].Entries) != 2 {
		t.Fatalf("情报数据迁移丢失: %+v", st.Feeds)
	}
	if len(st.Geo["cn"].Entries) != 1 {
		t.Fatalf("Geo 数据迁移丢失: %+v", st.Geo)
	}
	if st.Apply == nil || st.Apply.SnapshotID != "snap-1" || st.Apply.Counts["deny"] != 2 {
		t.Fatalf("apply 记录迁移丢失: %+v", st.Apply)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("迁移成功后旧文件应改名: %v", err)
	}
	backup := filepath.Join(dir, "state.json.migrated")
	if _, err := os.Stat(backup); err != nil {
		t.Fatalf("应保留迁移备份 %s: %v", backup, err)
	}
	// 再次读取必须只看数据库，不能重复导入或报错。
	again, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.Feeds["drop"].Count != 2 {
		t.Fatalf("迁移后二次读取不一致: %+v", again.Feeds)
	}
}

func TestMigrationRetriesOnUninitializedDB(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "state.json")
	raw := `{"version":1,"feeds":{"demo":{"url":"https://example.test/demo.txt","count":1,
		"updated_at":"2026-12-09T08:30:00Z","entries":["1.1.1.0/24"]}},"geo":{}}`
	if err := os.WriteFile(legacy, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	// 模拟上次升级只创建了空库就中断。
	path := filepath.Join(dir, "state.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Feeds["demo"].Count != 1 || len(st.Feeds["demo"].Entries) != 1 {
		t.Fatalf("未初始化数据库应重试导入: %+v", st.Feeds)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("重试成功后旧文件应改名: %v", err)
	}
}

func TestMigrateCorruptLegacyKeepsFile(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "state.json")
	if err := os.WriteFile(legacy, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.db")
	if _, err := Load(path); err == nil {
		t.Fatal("损坏的旧状态应报错")
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("失败时旧文件必须保留: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("解析失败不应创建数据库: %v", err)
	}
}

func TestLockMutualExclusion(t *testing.T) {
	dir := t.TempDir()
	unlock, err := Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(dir, ".state.lock")
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("锁文件应存在: %v", err)
	}
	unlock()
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("解锁后锁文件应删除: %v", err)
	}
	unlock2, err := Lock(dir)
	if err != nil {
		t.Fatalf("解锁后应能再次获取: %v", err)
	}
	unlock2()
}

func TestConcurrentReadWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.db")
	if err := testState().Save(path); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			st := testState()
			st.Feeds["drop"] = FeedState{URL: "https://example.test/drop.txt", Count: i,
				UpdatedAt: time.Now().UTC(), Entries: []string{"1.1.1.0/24"}}
			if err := st.Save(path); err != nil {
				errs <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			if _, err := Load(path); err != nil {
				errs <- err
				return
			}
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("并发读写失败: %v", err)
	}
}
