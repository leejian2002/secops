package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/geo"
	"secops/internal/policy"
	"secops/internal/store"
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

// TestGeoSettingsScopeValidation 覆盖"模式/粒度/国家"的取值校验：
// ASN 不在后端能力内，必须 400 并说清原因，而不是静默接受。
func TestGeoSettingsScopeValidation(t *testing.T) {
	s := newSettingsTestServer(t)
	for _, body := range []string{
		`{"mode":"allow-all"}`,
		`{"granularity":"asn"}`,
		`{"granularity":"province","provinces":[]}`,
		`{"countries":["CHN"]}`,
		`{"countries":["C"]}`,
	} {
		if rec := postJSON(t, s.handleGeoSettings, body); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s 应 400，实际 %d: %s", body, rec.Code, rec.Body.String())
		}
	}
	rec := postJSON(t, s.handleGeoSettings, `{"granularity":"asn"}`)
	if !strings.Contains(rec.Body.String(), "ASN") {
		t.Fatalf("应说明 ASN 不可用的原因：%s", rec.Body.String())
	}
}

// TestGeoSettingsClearsProvinceResidue 验证切回国家级时清掉残留的省/市参数：
// 旧版按省生成后会在 runtime-settings.json 留下 provinces:["JIANGSU"]，
// 它不再参与生成（键由选择推导），留着只会让排查误判生成口径。
func TestGeoSettingsClearsProvinceResidue(t *testing.T) {
	s := newSettingsTestServer(t)
	rec := postJSON(t, s.handleGeoSettings,
		`{"mode":"deny-only","granularity":"country","countries":["CN"],"provinces":["JIANGSU"],"no_build":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("保存应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	rt, err := config.LoadRuntimeSettings(s.Paths.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if rt.Geo.Provinces != nil && len(*rt.Geo.Provinces) != 0 {
		t.Fatalf("国家级不应保留省/州参数：%v", *rt.Geo.Provinces)
	}
	if len(s.Cfg.Geo.Provinces) != 0 {
		t.Fatalf("内存配置也不应保留省/州参数：%v", s.Cfg.Geo.Provinces)
	}
}

// TestGeoSettingsCityBuildUsesProvince 验证省/市粒度的“保存即生成”：
// 键必须是层级键（cn-beijing / cn-fujian-fuzhou），所以生成时必须把省/州一起传给构建，
// 不能只给城市（否则会因“同名城市可能跨省”被拒绝）。
func TestGeoSettingsCityBuildUsesProvince(t *testing.T) {
	s := newSettingsTestServer(t)
	// 城市粒度读的是 City 库路径（GeoDataFile 指向 Country 库，不能混用）。
	dataFile := config.GeoLibraryFile(s.Paths.StateDir, geo.KindCity)
	if err := os.MkdirAll(filepath.Dir(dataFile), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dataFile, []byte(geo.SampleCSV()), 0o600); err != nil {
		t.Fatal(err)
	}
	buildAndCheck := func(body, wantKey string, wantParams *store.GeoParams) {
		t.Helper()
		rec := postJSON(t, s.handleGeoSettings, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("保存应 200，实际 %d: %s", rec.Code, rec.Body.String())
		}
		var started struct {
			Job *jobState `json:"job"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil {
			t.Fatal(err)
		}
		if started.Job == nil {
			t.Fatalf("省/市粒度保存后应启动生成：%s", rec.Body.String())
		}
		job := waitJob(t, s.handleGeoBuildStatus, started.Job.ID)
		if job.Status != jobDone {
			t.Fatalf("生成应成功，实际 %s: %s", job.Status, job.Error)
		}
		st, err := store.Load(s.Paths.StatePath)
		if err != nil {
			t.Fatal(err)
		}
		g, ok := st.Geo[wantKey]
		if !ok || len(g.Entries) == 0 {
			t.Fatalf("应生成 %s 集合：%+v", wantKey, st.Geo)
		}
		if g.Params == nil || g.Params.Country != wantParams.Country ||
			g.Params.Province != wantParams.Province || g.Params.City != wantParams.City {
			t.Fatalf("集合应记录层级参数 %+v，实际 %+v", wantParams, g.Params)
		}
	}
	buildAndCheck(`{"mode":"deny-only","granularity":"province","countries":["CN"],"provinces":["Beijing"],"cities":[]}`,
		"cn-beijing", &store.GeoParams{Country: "CN", Province: "Beijing"})
	buildAndCheck(`{"mode":"deny-only","granularity":"city","countries":["CN"],"provinces":["Fujian"],"cities":["Fuzhou"]}`,
		"cn-fujian-fuzhou", &store.GeoParams{Country: "CN", Province: "Fujian", City: "Fuzhou"})
}

// TestGeoSettingsSaveThenBuild 验证"保存即生成"：
// 没库/没国家时给出下一步提示且不建任务；装库后保存会真生成集合，并回显策略引用条数。
func TestGeoSettingsSaveThenBuild(t *testing.T) {
	s := newSettingsTestServer(t)

	rec := postJSON(t, s.handleGeoSettings, `{"mode":"deny-only","granularity":"country","countries":["CN"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("保存应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "未装库") || strings.Contains(rec.Body.String(), `"job":{`) {
		t.Fatalf("没库时应提示先装库且不启动任务：%s", rec.Body.String())
	}

	rec = postJSON(t, s.handleGeoSettings, `{"mode":"deny-only","countries":[]}`)
	if !strings.Contains(rec.Body.String(), "还没选国家") {
		t.Fatalf("没选国家时应明确提示：%s", rec.Body.String())
	}

	// 装上"库"：用合成 CSV（与 GeoLite2 转换后的列序一致）。
	dataFile := config.GeoDataFile(s.Paths.StateDir)
	if err := os.MkdirAll(filepath.Dir(dataFile), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dataFile, []byte(geo.SampleCSV()), 0o600); err != nil {
		t.Fatal(err)
	}

	rec = postJSON(t, s.handleGeoSettings, `{"mode":"deny-only","granularity":"country","countries":["CN"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("保存应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var started struct {
		Job *jobState `json:"job"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	if started.Job == nil {
		t.Fatalf("有库且选了国家时应启动生成任务：%s", rec.Body.String())
	}
	job := waitJob(t, s.handleGeoBuildStatus, started.Job.ID)
	if job.Status != jobDone {
		t.Fatalf("生成应成功，实际 %s: %s", job.Status, job.Error)
	}
	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	g, ok := st.Geo["cn"]
	if !ok || len(g.Entries) == 0 {
		t.Fatalf("state.Geo[cn] 应有条目：%+v", st.Geo)
	}

	// 策略里引用一条，再生成一次，看回显的 policy_refs。
	policyPath := policy.BasePolicyPath(s.Paths.PolicyDir)
	raw := `{"table":"` + s.Cfg.Firewall.Table + `","geo":["` + g.Entries[0] + `"]}`
	if err := os.WriteFile(policyPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = postJSON(t, s.handleGeoSettings, `{"mode":"deny-only","granularity":"country","countries":["CN"]}`)
	if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	if started.Job == nil {
		t.Fatalf("第二次保存也应启动生成：%s", rec.Body.String())
	}
	job = waitJob(t, s.handleGeoBuildStatus, started.Job.ID)
	if job.Status != jobDone {
		t.Fatalf("第二次生成应成功，实际 %s: %s", job.Status, job.Error)
	}
	b, _ := json.Marshal(job.Result)
	var res geoBuildResult
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatal(err)
	}
	if res.PolicyTotal != 1 || res.PolicyRefs["cn"] != 1 {
		t.Fatalf("策略引用应回显 1/1，实际 total=%d refs=%v note=%q",
			res.PolicyTotal, res.PolicyRefs, res.PolicyNote)
	}
	if res.PolicyNote != "" {
		t.Fatalf("有引用时不该出现“未被策略引用”提示：%q", res.PolicyNote)
	}
}
