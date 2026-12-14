package scanwatch

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func logLine(ip, ts string, status int, ua string) string {
	return ip + ` - - [` + ts + `] "GET /x HTTP/1.1" ` + strconv.Itoa(status) + ` 123 "-" "` + ua + `" rt=0.001 urt=-`
}

func TestParseLine(t *testing.T) {
	ok := logLine("203.0.113.9", "14/Dec/2026:10:00:00 +0800", 404, "sqlmap/1.8")
	l, good := ParseLine(ok)
	if !good {
		t.Fatalf("secops 格式应能解析: %s", ok)
	}
	if l.IP != "203.0.113.9" || l.Status != 404 || l.Method != "GET" || l.UA != "sqlmap/1.8" {
		t.Fatalf("解析结果错误: %+v", l)
	}
	if l.Time.IsZero() || l.Time.Year() != 2026 {
		t.Fatalf("时间解析错误: %v", l.Time)
	}

	combined := `198.51.100.7 - - [14/Dec/2026:10:00:00 +0800] "POST /login HTTP/1.1" 401 12 "-" "Mozilla/5.0"`
	l, good = ParseLine(combined)
	if !good || l.Method != "POST" || l.Status != 401 {
		t.Fatalf("combined 格式应能解析: %+v", l)
	}

	for _, bad := range []string{"", "garbage", `1.2.3.4 - - [bad-time] "GET / HTTP/1.1" 200 1 "-" "-"`} {
		if _, good := ParseLine(bad); good {
			t.Errorf("不应解析: %q", bad)
		}
	}
}

func addBurst(w *Watcher, ip string, start time.Time, n, goodN int, interval time.Duration) []Event {
	var evs []Event
	for i := 0; i < n; i++ {
		status := 404
		if i < goodN {
			status = 200
		}
		evs = append(evs, w.Add(Line{IP: ip, Time: start.Add(time.Duration(i) * interval), Status: status, UA: "sqlmap/1.8"})...)
	}
	return evs
}

func kinds(evs []Event) map[string]int {
	m := map[string]int{}
	for _, e := range evs {
		m[e.Kind]++
	}
	return m
}

func TestScanThreshold(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

	// 31 次请求、26 次 4xx（83.9%）→ 疑似扫描
	evs := addBurst(New(Config{}), "203.0.113.9", base, 31, 5, 2*time.Second)
	if k := kinds(evs); k["scan"] != 1 {
		t.Fatalf("应产出 1 条 scan 事件，实际 %v（%+v）", k, evs)
	}
	var scan *Event
	for i := range evs {
		if evs[i].Kind == "scan" {
			scan = &evs[i]
		}
	}
	if scan.Status4xx+scan.Status5xx != 26 || scan.Total != 31 {
		t.Errorf("统计错误: %+v", scan)
	}
	if scan.ErrorRatio <= 0.8 {
		t.Errorf("4xx/5xx 占比应 >0.8，实际 %.3f", scan.ErrorRatio)
	}

	// 恰好 30 次（总量不 >30）→ 不产出 scan
	if k := kinds(addBurst(New(Config{}), "203.0.113.10", base, 30, 0, 2*time.Second)); k["scan"] != 0 {
		t.Errorf("总量 30 不应触发（判定是严格大于）: %v", k)
	}

	// 31 次但 4xx 占比低 → 不产出 scan
	if k := kinds(addBurst(New(Config{}), "203.0.113.11", base, 31, 20, 2*time.Second)); k["scan"] != 0 {
		t.Errorf("4xx 占比低不应触发: %v", k)
	}

	// 静默期：同一波继续加请求，不重复产出
	w := New(Config{})
	if k := kinds(addBurst(w, "203.0.113.12", base, 31, 0, 2*time.Second)); k["scan"] != 1 {
		t.Fatalf("首轮应产出 1 条: %v", k)
	}
	if k := kinds(addBurst(w, "203.0.113.12", base.Add(40*time.Second), 5, 0, 2*time.Second)); k["scan"] != 0 {
		t.Errorf("静默期内不应重复产出: %v", k)
	}
}

func TestWindowPrunesOldEntries(t *testing.T) {
	w := New(Config{})
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	// 先塞 30 条 4xx，但都落在 10 分钟前：滑窗里应被清空
	for i := 0; i < 30; i++ {
		w.Add(Line{IP: "203.0.113.20", Time: base.Add(time.Duration(i) * time.Second), Status: 404})
	}
	evs := w.Add(Line{IP: "203.0.113.20", Time: base.Add(10 * time.Minute), Status: 404})
	for _, e := range evs {
		if e.Kind == "scan" {
			t.Fatalf("窗口外的旧记录未清理，误报: %+v", e)
		}
	}
}

func TestRhythmRegularVsIrregular(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	w := New(Config{})
	var evs []Event
	for i := 0; i < 12; i++ {
		evs = append(evs, w.Add(Line{IP: "203.0.113.30", Time: base.Add(time.Duration(i) * 500 * time.Millisecond), Status: 200})...)
	}
	if k := kinds(evs); k["rhythm"] != 1 {
		t.Fatalf("固定 500ms 间隔应判定为机器节奏: %v", k)
	}
	for _, e := range evs {
		if e.Kind == "rhythm" && (e.CV == nil || *e.CV > 0.25 || e.Samples < 8) {
			t.Errorf("节奏事件字段异常: %+v", e)
		}
	}

	// 不规则间隔（人类浏览）不应判定
	w2 := New(Config{})
	offsets := []time.Duration{0, 120 * time.Millisecond, 3 * time.Second, 3500 * time.Millisecond, 9 * time.Second, 9300 * time.Millisecond, 20 * time.Second, 24 * time.Second, 40 * time.Second}
	t0 := base
	var evs2 []Event
	for _, off := range offsets {
		evs2 = append(evs2, w2.Add(Line{IP: "203.0.113.31", Time: t0.Add(off), Status: 200})...)
	}
	if k := kinds(evs2); k["rhythm"] != 0 {
		t.Errorf("不规则间隔不应判定为机器节奏: %v", k)
	}
}

func TestTailerIncrementalAndRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	state := filepath.Join(dir, "offset.json")
	if err := os.WriteFile(path, []byte("a\nb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tl := NewTailer(path, state)
	lines, err := tl.Poll()
	if err != nil || len(lines) != 2 || lines[0] != "a" {
		t.Fatalf("首次读取错误: %v %v", lines, err)
	}
	if lines, _ := tl.Poll(); len(lines) != 0 {
		t.Fatalf("没有新内容不应重复返回: %v", lines)
	}

	// 追加一整行 + 半行：只返回完整行
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString("c\nd-part")
	f.Close()
	lines, err = tl.Poll()
	if err != nil || len(lines) != 1 || lines[0] != "c" {
		t.Fatalf("半行不应返回: %v %v", lines, err)
	}
	f, _ = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString("ial\n")
	f.Close()
	lines, _ = tl.Poll()
	if len(lines) != 1 || lines[0] != "d-partial" {
		t.Fatalf("补齐半行后应返回完整行: %v", lines)
	}

	// offset 持久化：新 Tailer 不应重读
	if off := NewTailer(path, state).Offset(); off == 0 {
		t.Fatalf("offset 未持久化")
	}

	// 轮转（truncate）：从头读
	if err := os.WriteFile(path, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lines, err = tl.Poll()
	if err != nil || len(lines) != 1 || lines[0] != "x" {
		t.Fatalf("truncate 后应从头读: %v %v", lines, err)
	}

	// 轮转（rename + 新建）：同样从头读
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("y1\ny2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lines, err = tl.Poll()
	if err != nil || len(lines) != 2 || strings.Join(lines, ",") != "y1,y2" {
		t.Fatalf("rename 轮转后应从头读: %v %v", lines, err)
	}
}
