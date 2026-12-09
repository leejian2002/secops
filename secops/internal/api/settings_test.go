package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"

	"secops/internal/audit"
	"secops/internal/config"
)

func newSettingsTestServer(t *testing.T) *Server {
	t.Helper()
	cfg := config.Default()
	cfg.Rebase(t.TempDir())
	p := cfg.Paths()
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	lg, err := audit.Open(p.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	return &Server{Cfg: cfg, Paths: p, Log: lg}
}

func getJSON(t *testing.T, h http.HandlerFunc, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func TestScanSettingsUpdateAndValidate(t *testing.T) {
	s := newSettingsTestServer(t)

	if rec := postJSON(t, s.handleScanSettings, `{"scan_roots":["relative/path"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("相对路径应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, s.handleScanSettings, `{"full_scan_at":"99:99"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法时间应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, s.handleScanSettings, `{"incremental_minutes":0}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("间隔 0 应 400，实际 %d", rec.Code)
	}

	body := `{"scan_roots":["/srv/"],"exclude_dirs":["/proc","/sys/"],
		"full_scan_enabled":true,"full_scan_at":"MON 04:15","full_scan_roots":["/"],
		"incremental_enabled":true,"incremental_minutes":30,"incremental_roots":["/home","/tmp"]}`
	rec := postJSON(t, s.handleScanSettings, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("合法扫描计划应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if s.Cfg.AV.FullScanAt != "MON 04:15" || s.Cfg.AV.IncrementalMinutes != 30 {
		t.Fatalf("内存配置未更新: %+v", s.Cfg.AV)
	}
	if got := s.Cfg.AV.ScanRoots; len(got) != 1 || got[0] != "/srv" {
		t.Fatalf("扫描根应被 clean 成 /srv，实际 %v", got)
	}
	if _, err := os.Stat(config.RuntimeSettingsPath(s.Paths.StateDir)); err != nil {
		t.Fatalf("运行期设置文件应存在: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(config.RuntimeSettingsPath(s.Paths.StateDir))
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("运行期设置权限应为 0600，实际 %o", perm)
		}
	}

	rec = getJSON(t, s.handleScanSettings, "/api/v1/settings/scan")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET 应 200，实际 %d", rec.Code)
	}
	var v scanSettingsView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if !v.FullScanEnabled || v.FullScanAt != "MON 04:15" || v.IncrementalMinutes != 30 {
		t.Fatalf("GET 视图不对: %+v", v)
	}

	if n, err := audit.Verify(s.Paths.AuditPath); err != nil || n == 0 {
		t.Fatalf("改扫描计划应写审计，n=%d err=%v", n, err)
	}
}

func TestAlertSettingsNoSecretLeak(t *testing.T) {
	s := newSettingsTestServer(t)

	if rec := postJSON(t, s.handleAlertSettings, `{"channels":["sms"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法通道应 400，实际 %d", rec.Code)
	}
	if rec := postJSON(t, s.handleAlertSettings, `{"webhook":"ftp://example.com/x"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 webhook 应 400，实际 %d", rec.Code)
	}
	if rec := postJSON(t, s.handleAlertSettings, `{"to":["not-an-email"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法接收人应 400，实际 %d", rec.Code)
	}

	const pass = "s3cret pass"
	const hook = "https://hooks.example.com/services/abc?token=topsecret"
	body := `{"channels":["mail","webhook"],"smtp_host":"smtp.example.com","smtp_port":587,
		"smtp_user":"ops","smtp_password":"` + pass + `","from":"secops@example.com",
		"to":["ops@example.com"],"webhook":"` + hook + `"}`
	rec := postJSON(t, s.handleAlertSettings, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("合法告警配置应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), pass) {
		t.Fatal("响应里出现了 SMTP 明文密码")
	}
	if strings.Contains(rec.Body.String(), "topsecret") {
		t.Fatal("响应里出现了 webhook 的查询串（可能含 token）")
	}
	if s.Cfg.Notify.SMTPPassword != pass {
		t.Fatal("内存配置应保存密码（否则告警发不出去）")
	}
	if !strings.Contains(rec.Body.String(), `"has_password":true`) {
		t.Fatalf("应回显 has_password=true：%s", rec.Body.String())
	}

	rt, err := config.LoadRuntimeSettings(s.Paths.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if rt.Alert.SMTPPassword == nil || *rt.Alert.SMTPPassword != pass {
		t.Fatal("运行期设置应持久化密码（文件 0600）")
	}
	if rt.Alert.Webhook == nil || *rt.Alert.Webhook != hook {
		t.Fatal("运行期设置应持久化完整 webhook（界面不回显但程序要用）")
	}

	rec = getJSON(t, s.handleAlertSettings, "/api/v1/settings/alert")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET 应 200，实际 %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), pass) || strings.Contains(rec.Body.String(), "topsecret") {
		t.Fatalf("GET 不应回显密码或 webhook token：%s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"has_password":true`) {
		t.Fatalf("GET 应显示 has_password=true：%s", rec.Body.String())
	}
}

func TestGeoSettingsToggleAndDownloadGate(t *testing.T) {
	s := newSettingsTestServer(t)

	if rec := postJSON(t, s.handleGeoSettings, `{"source":"bogus"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法数据源应 400，实际 %d", rec.Code)
	}
	rec := postJSON(t, s.handleGeoSettings, `{"enabled":false,"source":"local"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("关闭 GeoIP 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	st := s.geoStatusView()
	if st.Enabled || st.Source != "local" || st.DownloadAllowed {
		t.Fatalf("GeoIP 状态不对: %+v", st)
	}

	rec = postJSON(t, s.handleGeoDownload, `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("关闭后下载应 400，实际 %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "关闭") {
		t.Fatalf("应明确提示 GeoIP 已关闭：%s", rec.Body.String())
	}
}

func TestCleanPathList(t *testing.T) {
	got, err := cleanPathList([]string{" /srv/ ", "/srv", "", "/home//ops"}, 10, "扫描根")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "/srv" || got[1] != "/home/ops" {
		t.Fatalf("路径去重/清理不对: %v", got)
	}
	if _, err := cleanPathList([]string{"../../etc"}, 10, "扫描根"); err == nil {
		t.Fatal("相对路径应被拒绝")
	}
	if _, err := cleanPathList([]string{"/a", "/b", "/c"}, 2, "扫描根"); err == nil {
		t.Fatal("超过上限应被拒绝")
	}
}
