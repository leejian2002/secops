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
	for _, tpl := range v.Templates {
		if strings.TrimSpace(tpl.Desc) == "" {
			t.Fatalf("模板 %s 缺少用途说明（界面要显示「说明」列）", tpl.Name)
		}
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

func TestF2BInstallRequiresConfirm(t *testing.T) {
	s := newSettingsTestServer(t)
	if rec := postJSON(t, s.handleF2BInstall, `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("安装缺少 confirm 应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, s.handleF2BInstall, `{"confirm":true,"dry_run":true,"distro":"nope"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("未知发行版的演练应 400，实际 %d", rec.Code)
	}
}

func TestF2BInstallDryRunPlan(t *testing.T) {
	s := newSettingsTestServer(t)
	rec := postJSON(t, s.handleF2BInstall, `{"dry_run":true,"distro":"debian"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("dry-run 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "apt-get") || !strings.Contains(body, "planned") {
		t.Fatalf("dry-run 应返回 Ubuntu/Debian 的安装步骤：%s", body)
	}
	if strings.Contains(body, "wrote") {
		t.Fatalf("dry-run 不应执行安装：%s", body)
	}
}

func TestF2BUnbanRequiresConfirm(t *testing.T) {
	s := newSettingsTestServer(t)
	rec := postJSON(t, s.handleF2BUnban, `{"jail":"sshd","ip":"203.0.113.9"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("解封缺少 confirm 应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "confirm") {
		t.Fatalf("错误信息应说明需要 confirm：%s", rec.Body.String())
	}
}

func TestF2BInstallStatusEmpty(t *testing.T) {
	s := newSettingsTestServer(t)
	rec := getJSON(t, s.handleF2BInstallStatus, "/api/v1/f2b/install/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("install/status 应 200，实际 %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"job":null`) {
		t.Fatalf("没有安装任务时应返回 job:null：%s", rec.Body.String())
	}
}
