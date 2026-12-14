package scanwatch

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestStateSnapshotRestore 覆盖"daemon 重启后窗口续上"：重启前后的请求量
// 要合并计算，否则每次升级都会让正在扫描的 IP 归零重来。
func TestStateSnapshotRestore(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	w := New(Config{})
	addBurst(w, "203.0.113.40", base, 20, 0, time.Second)

	now := base.Add(30 * time.Second)
	st := w.Snapshot(now)
	if len(st.IPs) != 1 || len(st.IPs[0].Samples) != 20 {
		t.Fatalf("快照应保留 20 条窗口内样本: %+v", st)
	}

	w2 := New(Config{})
	w2.Restore(st, now.Add(5*time.Second))
	if w2.TrackedIPs() != 1 {
		t.Fatalf("恢复后应有 1 个 IP，实际 %d", w2.TrackedIPs())
	}
	// 再补 12 条 → 共 32 条 > 30，且全是 4xx → 应产出 scan 事件
	evs := addBurst(w2, "203.0.113.40", now.Add(10*time.Second), 12, 0, time.Second)
	if k := kinds(evs); k["scan"] != 1 {
		t.Fatalf("重启续读后应命中扫描阈值: %v（%+v）", k, evs)
	}

	// 窗口外样本应在下一次快照里被裁掉
	later := now.Add(10 * time.Minute)
	if st2 := w2.Snapshot(later); len(st2.IPs) != 0 {
		t.Fatalf("窗口外的 IP 不应留在快照里: %+v", st2.IPs)
	}
}

// TestCooldownSurvivesRestart 保证"同 IP 同类型静默期"跨重启仍然生效：
// 否则重启一次就会把同一个 IP 再报一遍。
func TestCooldownSurvivesRestart(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	w := New(Config{})
	if k := kinds(addBurst(w, "203.0.113.41", base, 31, 0, time.Second)); k["scan"] != 1 {
		t.Fatalf("首轮应产出 1 条: %v", k)
	}
	now := base.Add(time.Minute)
	st := w.Snapshot(now)
	if len(st.Cooldowns) == 0 {
		t.Fatal("快照应保留静默期记录")
	}
	w2 := New(Config{})
	w2.Restore(st, now)
	// 静默期内再来一波不应重复产出
	if k := kinds(addBurst(w2, "203.0.113.41", now.Add(10*time.Second), 5, 0, time.Second)); k["scan"] != 0 {
		t.Fatalf("重启后静默期应仍生效: %v", k)
	}
}

func writeGz(t *testing.T, path string, lines []string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	for _, l := range lines {
		if _, err := zw.Write([]byte(l + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestTailerRotatedGzip 覆盖"读已轮转的 .gz"：同一文件只消费一次，
// 换一个 Tailer（模拟重启）也不会重复读。
func TestTailerRotatedGzip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	state := filepath.Join(dir, "offset.json")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	gzPath := path + ".1.gz"
	writeGz(t, gzPath, []string{"line-1", "line-2"})

	tl := NewTailer(path, state)
	if lines, _ := tl.PollRotated(); len(lines) != 0 {
		t.Fatalf("未开启 read_gzip 时不应读 .gz: %v", lines)
	}
	tl.EnableGzip(true)
	lines, err := tl.PollRotated()
	if err != nil || len(lines) != 2 || lines[0] != "line-1" {
		t.Fatalf("应读到 2 行 gz 内容: %v %v", lines, err)
	}
	if lines, _ := tl.PollRotated(); len(lines) != 0 {
		t.Fatalf("同一 .gz 不应重复消费: %v", lines)
	}

	// 模拟重启：state 文件里的标记要让它跳过已读文件
	tl2 := NewTailer(path, state)
	tl2.EnableGzip(true)
	if lines, _ := tl2.PollRotated(); len(lines) != 0 {
		t.Fatalf("重启后不应重复消费已读 .gz: %v", lines)
	}

	// 新出现的轮转文件要能接上
	writeGz(t, path+".2.gz", []string{"line-3"})
	if lines, _ := tl2.PollRotated(); len(lines) != 1 || lines[0] != "line-3" {
		t.Fatalf("新轮转文件应被读取: %v", lines)
	}

	// 与主日志无关的压缩文件必须忽略
	writeGz(t, filepath.Join(dir, "other.log.1.gz"), []string{"wrong"})
	if lines, _ := tl2.PollRotated(); len(lines) != 0 {
		t.Fatalf("不应读取无关的 .gz: %v", lines)
	}
}

// TestEventStoreRingAndIgnore 覆盖 Web/CLI 读取的那份事件库与忽略名单。
func TestEventStoreRingAndIgnore(t *testing.T) {
	dir := t.TempDir()
	path := EventStorePath(dir)
	now := time.Now().UTC()
	s, err := LoadEventStore(path)
	if err != nil {
		t.Fatal(err)
	}
	var recs []Record
	for i := 0; i < maxRecords+20; i++ {
		recs = append(recs, Record{Event: Event{Kind: "scan", IP: "203.0.113.50"}, DetectedAt: now})
	}
	s.Add(recs, now)
	if len(s.Events) != maxRecords {
		t.Fatalf("环形缓冲应保留 %d 条，实际 %d", maxRecords, len(s.Events))
	}
	if s.Total != maxRecords+20 {
		t.Fatalf("累计计数不应被截断: %d", s.Total)
	}
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	back, err := LoadEventStore(path)
	if err != nil || len(back.Events) != maxRecords || back.Total != maxRecords+20 {
		t.Fatalf("事件库读回不一致: %v %+v", err, back)
	}

	igPath := IgnoreListPath(dir)
	ig, err := LoadIgnoreList(igPath)
	if err != nil {
		t.Fatal(err)
	}
	if !ig.Set("203.0.113.50", true) || !ig.Contains("203.0.113.50") {
		t.Fatal("忽略名单应加入该 IP")
	}
	if ig.Set("203.0.113.50", true) {
		t.Fatal("重复忽略不应报告变更")
	}
	if err := ig.Save(igPath); err != nil {
		t.Fatal(err)
	}
	back2, err := LoadIgnoreList(igPath)
	if err != nil || !back2.Contains("203.0.113.50") {
		t.Fatalf("忽略名单读回失败: %v %+v", err, back2)
	}
	if !back2.Set("203.0.113.50", false) || back2.Contains("203.0.113.50") {
		t.Fatal("取消忽略应生效")
	}
}

// TestOffsetPathDistinct 保证多日志源各用各的游标。
func TestOffsetPathDistinct(t *testing.T) {
	a := OffsetPath("/var/lib/secops", "/var/log/nginx/a.log")
	b := OffsetPath("/var/lib/secops", "/var/log/nginx/b.log")
	if a == b {
		t.Fatalf("不同日志源不应共用 offset 文件: %s", a)
	}
	if a != OffsetPath("/var/lib/secops", "/var/log/nginx/a.log") {
		t.Fatal("同一路径应稳定映射到同一文件")
	}
}
