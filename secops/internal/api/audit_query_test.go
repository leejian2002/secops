package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"secops/internal/audit"
)

func appendAuditForTest(t *testing.T, s *Server) {
	t.Helper()
	entries := []audit.Entry{
		{Actor: "web:uid=0", Action: "fw.apply", Target: "inet/secops", Result: "ok", Detail: map[string]any{"reason": "test"}},
		{Actor: "web:uid=0", Action: "intel.sync", Target: "spamhaus-drop", Result: "error", Detail: map[string]any{"error": "timeout"}},
		{Actor: "auto-guard", Action: "fw.rollback", Target: "inet/secops", Result: "ok"},
	}
	for _, e := range entries {
		if _, err := s.Log.Append(e); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuditQueryFiltersAndPaging(t *testing.T) {
	s := newSettingsTestServer(t)
	appendAuditForTest(t, s)

	rec := getJSON(t, s.handleAuditQuery, "/api/v1/audit?action=fw.&limit=10")
	if rec.Code != http.StatusOK {
		t.Fatalf("查询应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var v auditQueryResp
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.Total != 2 || v.Returned != 2 {
		t.Fatalf("action=fw. 应命中 2 条，实际 total=%d returned=%d", v.Total, v.Returned)
	}

	rec = getJSON(t, s.handleAuditQuery, "/api/v1/audit?result=error&limit=10")
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.Total != 1 || !strings.Contains(string(v.Entries[0]), "intel.sync") {
		t.Fatalf("result=error 过滤不对: %s", rec.Body.String())
	}

	rec = getJSON(t, s.handleAuditQuery, "/api/v1/audit?limit=1&offset=1")
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.Total != 3 || v.Returned != 1 || v.Offset != 1 {
		t.Fatalf("分页结果不对: total=%d returned=%d offset=%d", v.Total, v.Returned, v.Offset)
	}
}

func TestAuditVerifyDetectsTamper(t *testing.T) {
	s := newSettingsTestServer(t)
	appendAuditForTest(t, s)

	rec := getJSON(t, s.handleAuditVerify, "/api/v1/audit/verify")
	var v map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v["valid"] != true || v["entries"].(float64) != 3 {
		t.Fatalf("初始链应有效且 3 条: %s", rec.Body.String())
	}

	f, err := os.OpenFile(s.Paths.AuditPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"seq":99,"actor":"tamper"}` + "\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	rec = getJSON(t, s.handleAuditVerify, "/api/v1/audit/verify")
	v = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v["valid"] != false || v["error"] == nil {
		t.Fatalf("篡改后链应校验失败: %s", rec.Body.String())
	}
}

func TestAuditExportEscapesCSVFormula(t *testing.T) {
	s := newSettingsTestServer(t)
	if _, err := s.Log.Append(audit.Entry{Actor: "=cmd|' /C calc'!A0", Action: "test.formula", Target: "t", Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/audit/export?format=csv", nil)
	rec := httptest.NewRecorder()
	s.handleAuditExport(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("导出应 200，实际 %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `'=cmd|' /C calc'!A0`) {
		t.Fatalf("公式开头的字段应加单引号转义: %s", rec.Body.String())
	}
}

func TestAuditExportCSVAndJSONL(t *testing.T) {
	s := newSettingsTestServer(t)
	appendAuditForTest(t, s)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/audit/export?format=csv&action=fw.", nil)
	rec := httptest.NewRecorder()
	s.handleAuditExport(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("CSV 导出应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), ".csv") {
		t.Fatalf("应返回 CSV 附件: %s", rec.Header().Get("Content-Disposition"))
	}
	body := rec.Body.String()
	if !strings.Contains(body, "seq,ts,actor,action,target,result") || strings.Contains(body, "intel.sync") {
		t.Fatalf("CSV 应包含表头且按 action 过滤: %s", body)
	}
	if strings.Count(strings.TrimSpace(body), "\n") != 2 {
		t.Fatalf("应导出 2 条匹配记录: %s", body)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit/export?format=jsonl&action=fw.", nil)
	rec = httptest.NewRecorder()
	s.handleAuditExport(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("JSONL 导出应 200，实际 %d", rec.Code)
	}
	if lines := strings.Count(strings.TrimSpace(rec.Body.String()), "\n") + 1; lines != 2 {
		t.Fatalf("JSONL 应导出 2 行匹配记录，实际 %d: %s", lines, rec.Body.String())
	}
}
