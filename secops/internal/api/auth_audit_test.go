package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"secops/internal/audit"
)

func TestAuthAuditAppendAndAllowlist(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	lg, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Log: lg}

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/audit", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		s.handleAuthAudit(rr, req)
		return rr
	}

	rr := post(`{"action":"web.login","user":"admin","result":"ok","ip":"127.0.0.1","detail":{"reason":"test"}}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("合法审计应返回 200，实际 %d: %s", rr.Code, rr.Body.String())
	}
	n, err := audit.Verify(path)
	if err != nil || n != 1 {
		t.Fatalf("审计链应有一条且校验通过，n=%d err=%v", n, err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var e audit.Entry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &e); err != nil {
		t.Fatal(err)
	}
	if e.Actor != "web" || e.Action != "web.login" || e.Target != "admin" || e.Result != "ok" {
		t.Fatalf("审计字段不对: %+v", e)
	}
	if e.Detail["ip"] != "127.0.0.1" || e.Detail["reason"] != "test" {
		t.Fatalf("审计 detail 不对: %+v", e.Detail)
	}

	// 改密事件也走同一条链（密码本身不写入 detail）
	rr = post(`{"action":"web.password","user":"admin","result":"ok"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("改密审计应返回 200，实际 %d: %s", rr.Code, rr.Body.String())
	}
	if n, err := audit.Verify(path); err != nil || n != 2 {
		t.Fatalf("审计链应有两行，n=%d err=%v", n, err)
	}

	// 白名单之外的动作必须拒绝，且不能写链
	rr = post(`{"action":"fw.apply","user":"admin","result":"ok"}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("非白名单动作应返回 400，实际 %d", rr.Code)
	}
	if n, err := audit.Verify(path); err != nil || n != 2 {
		t.Fatalf("被拒绝的动作不应写链，n=%d err=%v", n, err)
	}
}
