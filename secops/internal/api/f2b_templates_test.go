package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"secops/internal/f2b"
)

func findTemplate(v f2bStatusView, name string) (f2bTemplateView, bool) {
	for _, tpl := range v.Templates {
		if tpl.Name == name {
			return tpl, true
		}
	}
	return f2bTemplateView{}, false
}

// TestF2BTemplateLogPathOverride：内置模板的日志路径必须能改，并且改完的回显/预览都按新值走。
func TestF2BTemplateLogPathOverride(t *testing.T) {
	s := newSettingsTestServer(t)
	rec := postJSON(t, s.handleF2BTemplates, `{"name":"sshd-ddos","logpath":"/opt/app/logs/auth.log"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("改日志路径应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := f2b.LoadTemplateStore(s.Paths.StateDir); err != nil {
		t.Fatalf("模板设置应已落盘: %v", err)
	}

	rec = getJSON(t, s.handleF2BStatus, "/api/v1/f2b/status")
	var v f2bStatusView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	tpl, ok := findTemplate(v, "sshd-ddos")
	if !ok {
		t.Fatal("状态里应仍有 sshd-ddos")
	}
	if tpl.LogPath != "/opt/app/logs/auth.log" || !tpl.Overridden {
		t.Fatalf("覆盖未生效: logpath=%q overridden=%v", tpl.LogPath, tpl.Overridden)
	}
	if tpl.Mode != "ddos" || tpl.Filter != "sshd" {
		t.Errorf("sshd-ddos 应使用上游 filter=sshd + mode=ddos：%+v", tpl.Params)
	}

	// 预览要用改过的路径渲染，并给出可读诊断（测试机上该路径不存在）。
	rec = postJSON(t, s.handleF2BJail, `{"name":"sshd-ddos","dry_run":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("预览应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "logpath  = /opt/app/logs/auth.log") || !strings.Contains(body, "mode     = ddos") {
		t.Errorf("预览未按覆盖后的参数渲染：%s", body)
	}
	if !strings.Contains(body, `"code":"log_missing"`) || !strings.Contains(body, `"steps"`) {
		t.Errorf("预览应带可读诊断：%s", body)
	}
}

// TestF2BCustomTemplateCRUD：手工新增 → 列表可见 → 删除；删除内置模板后不再出现在列表。
func TestF2BCustomTemplateCRUD(t *testing.T) {
	s := newSettingsTestServer(t)
	body := `{"name":"myapp","filter":"myapp","logpath":"/opt/app/login.log","maxretry":3,
		"findtime":300,"bantime":3600,"port":"8080",
		"filter_text":"[Definition]\nfailregex = ^<HOST> login failed\n"}`
	rec := postJSON(t, s.handleF2BTemplates, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("新增模板应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}

	rec = getJSON(t, s.handleF2BStatus, "/api/v1/f2b/status")
	var v f2bStatusView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	tpl, ok := findTemplate(v, "myapp")
	if !ok {
		t.Fatal("新增的模板应出现在列表里")
	}
	if !tpl.Custom || tpl.MaxRetry != 3 || tpl.LogPath != "/opt/app/login.log" {
		t.Errorf("自定义模板字段不对: %+v", tpl)
	}
	if !strings.Contains(tpl.FilterText, "<HOST>") {
		t.Errorf("自建规则应回显给编辑表单: %q", tpl.FilterText)
	}
	if tpl.LogPresent {
		t.Errorf("测试机上 /opt/app/login.log 不应存在")
	}

	// 删除必须显式 confirm。
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/f2b/templates?name=myapp", nil)
	w := httptest.NewRecorder()
	s.handleF2BTemplates(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("删除缺少 confirm 应 400，实际 %d: %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/v1/f2b/templates?name=myapp&confirm=true", nil)
	w = httptest.NewRecorder()
	s.handleF2BTemplates(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("删除自定义模板应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	rec = getJSON(t, s.handleF2BStatus, "/api/v1/f2b/status")
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if _, ok := findTemplate(v, "myapp"); ok {
		t.Error("删除后模板不应再出现")
	}

	// 删除内置模板：从列表隐藏。
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/f2b/templates?name=wordpress-auth&confirm=true", nil)
	w = httptest.NewRecorder()
	s.handleF2BTemplates(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("删除内置模板应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	rec = getJSON(t, s.handleF2BStatus, "/api/v1/f2b/status")
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if _, ok := findTemplate(v, "wordpress-auth"); ok {
		t.Error("已删除的内置模板不应再出现")
	}
	if len(v.Templates) != len(f2b.Templates())-1 {
		t.Errorf("删除一个内置模板后应少一条，实际 %d", len(v.Templates))
	}
}

// TestF2BCustomTemplateRequiresFilterSource：本机没有该 filter 又没填自建规则时，必须给可行动作。
func TestF2BCustomTemplateRequiresFilterSource(t *testing.T) {
	s := newSettingsTestServer(t)
	rec := postJSON(t, s.handleF2BTemplates, `{"name":"myapp2","logpath":"/opt/app/login.log"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("缺少 filter 来源应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "filter.d/myapp2.conf") || !strings.Contains(rec.Body.String(), "failregex") {
		t.Errorf("错误信息应说明缺什么、怎么补：%s", rec.Body.String())
	}
}

// TestF2BTemplateDeleteUnknown：删除不存在的模板返回 404，不打挂页面。
func TestF2BTemplateDeleteUnknown(t *testing.T) {
	s := newSettingsTestServer(t)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/f2b/templates?name=nope&confirm=true", nil)
	w := httptest.NewRecorder()
	s.handleF2BTemplates(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("未知模板应 404，实际 %d: %s", w.Code, w.Body.String())
	}
}
