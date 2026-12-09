package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"secops/internal/f2b"
)

func TestF2BStatusListsTemplates(t *testing.T) {
	s := newSettingsTestServer(t)
	rec := getJSON(t, s.handleF2BStatus, "/api/v1/f2b/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var v f2bStatusView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Templates) != len(f2b.Templates()) {
		t.Fatalf("模板数应为 %d，实际 %d", len(f2b.Templates()), len(v.Templates))
	}
	if v.JailDir == "" || v.FilterDir == "" {
		t.Fatal("status 应回显 jail_dir/filter_dir")
	}
}

func TestF2BJailDryRunAndValidation(t *testing.T) {
	s := newSettingsTestServer(t)

	rec := postJSON(t, s.handleF2BJail, `{"name":"sshd","enabled":false,"dry_run":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("dry-run 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "[sshd]") || !strings.Contains(rec.Body.String(), "enabled  = false") {
		t.Fatalf("dry-run 应返回渲染后的 jail：%s", rec.Body.String())
	}

	if rec := postJSON(t, s.handleF2BJail, `{"name":"not-a-template","dry_run":true}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("未知模板应 400，实际 %d", rec.Code)
	}
	if rec := postJSON(t, s.handleF2BJail, `{"name":"sshd","maxretry":0,"dry_run":true}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 maxretry 应 400，实际 %d", rec.Code)
	}
	if rec := postJSON(t, s.handleF2BJail, `{"name":"sshd","enabled":true}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("缺少 confirm 的写操作应 400，实际 %d", rec.Code)
	}
}
