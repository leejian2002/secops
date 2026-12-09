package api

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/store"
)

func newExportServer(t *testing.T) *Server {
	t.Helper()
	cfg := config.Default()
	cfg.Rebase(t.TempDir())
	cfg.Intel.Feeds = []config.Feed{
		{Name: "feed-a", License: "A-lib", Enabled: true},
		{Name: "feed-b", License: "B-lib", Enabled: true},
	}
	p := cfg.Paths()
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	st := &store.State{
		Version: 1,
		Feeds: map[string]store.FeedState{
			"feed-a": {Count: 3, UpdatedAt: time.Now().UTC(),
				Entries: []string{"1.1.1.0/24", "2.2.2.2/32", "2606:4700::/32"}},
			"feed-b": {Count: 2, UpdatedAt: time.Now().UTC(),
				Entries: []string{"8.8.8.0/24", "9.9.9.9/32"}},
		},
		Geo: map[string]store.GeoState{},
	}
	if err := st.Save(p.StatePath); err != nil {
		t.Fatal(err)
	}
	lg, err := audit.Open(p.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	return &Server{Cfg: cfg, Paths: p, Log: lg}
}

func TestIntelEntriesFilterAndPaging(t *testing.T) {
	s := newExportServer(t)
	rec := httptest.NewRecorder()
	s.handleIntelEntries(rec, httptest.NewRequest("GET", "/api/v1/intel/entries", nil))
	if rec.Code != 200 {
		t.Fatalf("应 200，实际 %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"total":5`) || !strings.Contains(body, `"v4":4`) || !strings.Contains(body, `"v6":1`) {
		t.Fatalf("总数/族统计不对: %s", body)
	}

	// 按来源筛
	rec = httptest.NewRecorder()
	s.handleIntelEntries(rec, httptest.NewRequest("GET", "/api/v1/intel/entries?source=feed-b", nil))
	if !strings.Contains(rec.Body.String(), `"total":2`) {
		t.Fatalf("按来源筛应只剩 2 条: %s", rec.Body.String())
	}

	// 按族筛
	rec = httptest.NewRecorder()
	s.handleIntelEntries(rec, httptest.NewRequest("GET", "/api/v1/intel/entries?family=v6", nil))
	if !strings.Contains(rec.Body.String(), `"total":1`) {
		t.Fatalf("v6 应只剩 1 条: %s", rec.Body.String())
	}

	// 分页
	rec = httptest.NewRecorder()
	s.handleIntelEntries(rec, httptest.NewRequest("GET", "/api/v1/intel/entries?limit=2&offset=4", nil))
	if !strings.Contains(rec.Body.String(), `"rows":[`) || strings.Count(rec.Body.String(), `"cidr"`) != 1 {
		t.Fatalf("分页应只回 1 条: %s", rec.Body.String())
	}
}

func TestIntelExportCSVAndTXT(t *testing.T) {
	s := newExportServer(t)

	rec := httptest.NewRecorder()
	s.handleIntelExport(rec, httptest.NewRequest("GET", "/api/v1/intel/export?format=csv", nil))
	if rec.Code != 200 {
		t.Fatalf("导出应 200，实际 %d", rec.Code)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "secops-malicious-ips-") {
		t.Fatalf("应带下载文件名，实际 %q", cd)
	}
	body := rec.Body.String()
	for _, want := range []string{"cidr,family,source,source_license,feed_updated_at", "1.1.1.0/24,v4,feed-a,A-lib,", "2606:4700::/32,v6,feed-a"} {
		if !strings.Contains(body, want) {
			t.Fatalf("CSV 缺少 %q:\n%s", want, body)
		}
	}
	if !strings.Contains(body, "feed-b,B-lib,") {
		t.Fatalf("CSV 应包含各源许可: %s", body)
	}

	rec = httptest.NewRecorder()
	s.handleIntelExport(rec, httptest.NewRequest("GET", "/api/v1/intel/export?format=txt&source=feed-b", nil))
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	// 2 行注释 + 2 条数据
	if len(lines) != 4 {
		t.Fatalf("txt 应有 4 行，实际 %d:\n%s", len(lines), rec.Body.String())
	}
	if !strings.HasPrefix(lines[0], "#") || lines[3] != "9.9.9.9/32" {
		t.Fatalf("txt 格式不对:\n%s", rec.Body.String())
	}

	// 非法 format
	rec = httptest.NewRecorder()
	s.handleIntelExport(rec, httptest.NewRequest("GET", "/api/v1/intel/export?format=json", nil))
	if rec.Code != 400 {
		t.Fatalf("非法 format 应 400，实际 %d", rec.Code)
	}
}
