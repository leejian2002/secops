package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"secops/internal/av"
)

func TestAVScanValidation(t *testing.T) {
	s := newSettingsTestServer(t)

	if rec := postJSON(t, s.handleAVScan, `{"path":"relative/path"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("相对路径应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, s.handleAVScan, `{"path":"/no/such/secops/path"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("不存在的路径应 400，实际 %d", rec.Code)
	}
	if rec := postJSON(t, s.handleAVScan, `{"path":"`+s.Paths.QuarDir+`"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("隔离区自身应 400，实际 %d", rec.Code)
	}
	if rec := postJSON(t, s.handleAVScan, `{"path":"/tmp","action":"rm-rf"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法处置动作应 400，实际 %d", rec.Code)
	}

	rec := getJSON(t, s.handleAVStatus, "/api/v1/av/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status 应 200，实际 %d", rec.Code)
	}
	var v avStatusView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.Action == "" {
		t.Fatal("status 应回显当前处置动作")
	}
	if v.Health.State != av.StateNotInstalled && v.Health.State != av.StateClamdDown && v.Health.State != av.StateReady {
		t.Fatalf("health.state 取值非法：%q", v.Health.State)
	}
	if v.Health.Message == "" {
		t.Fatal("status 应带回引擎状态说明（界面直接展示，避免点下去才报错）")
	}
	if v.Recommendation.Path != "package" && v.Recommendation.Path != "source" {
		t.Fatalf("install_recommendation.path 取值非法：%q", v.Recommendation.Path)
	}
	// 三把引擎的体检结果必须随状态一起返回，界面才能先展示再让用户操作。
	if v.Engines.YARA.BuiltinRules == 0 {
		t.Fatal("engines.yara.builtin_rules 应大于 0")
	}
	if v.Engines.LMD.Message == "" {
		t.Fatal("engines.lmd.message 不能为空（没装也要说清下一步）")
	}
	if v.Engines.Summary == "" {
		t.Fatal("engines.summary 不能为空")
	}
	if !strings.Contains(v.Engines.Summary, "ClamAV") {
		t.Fatalf("summary 应包含各引擎结论：%q", v.Engines.Summary)
	}
	if v.Realtime.Message == "" {
		t.Fatal("realtime.message 不能为空（未启用也要说明）")
	}
}

// TestAVLMDUpdateValidation 校验 LMD 更新的闸门：未安装/缺 confirm 都必须是 400，
// 且要说清原因，不能静默或直接开跑。
func TestAVLMDUpdateValidation(t *testing.T) {
	s := newSettingsTestServer(t)
	rec := postJSON(t, s.handleAVLMDUpdate, `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("未确认/未安装时应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "LMD") {
		t.Fatalf("应提示与 LMD 相关的原因：%s", rec.Body.String())
	}

	st := getJSON(t, s.handleAVLMDStatus, "/api/v1/av/lmd/status")
	if st.Code != http.StatusOK || !strings.Contains(st.Body.String(), `"job":null`) {
		t.Fatalf("没有任务时应返回 job:null，实际 %d: %s", st.Code, st.Body.String())
	}
}

func TestAVInstallValidation(t *testing.T) {
	s := newSettingsTestServer(t)
	if rec := postJSON(t, s.handleAVInstall, `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("缺少 confirm 应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, s.handleAVInstall, `{"dry_run":true,"distro":"debian","path":"bogus"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 path 应 400，实际 %d", rec.Code)
	}
	if rec := postJSON(t, s.handleAVInstall, `{"dry_run":true,"distro":"plan9"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("未知发行版演练应 400，实际 %d", rec.Code)
	}
}

func TestAVInstallDryRun(t *testing.T) {
	s := newSettingsTestServer(t)
	rec := postJSON(t, s.handleAVInstall, `{"dry_run":true,"distro":"debian"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("dry-run 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "apt-get") || !strings.Contains(body, "planned") {
		t.Fatalf("dry-run 应回显 Debian 安装步骤：%s", body)
	}
	if !strings.Contains(body, `"recommendation"`) {
		t.Fatalf("应同时回显本次该走哪条安装路径：%s", body)
	}
}

// TestAVClamdStartConfirmGate 「启动 clamd」会拉起系统服务，缺 confirm 必须在
// 碰系统之前就 400；GET 也不允许。
func TestAVClamdStartConfirmGate(t *testing.T) {
	s := newSettingsTestServer(t)
	rec := postJSON(t, s.handleAVClamdStart, `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("缺少 confirm 应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "confirm") {
		t.Fatalf("应提示需要 confirm=true：%s", rec.Body.String())
	}
	get := getJSON(t, s.handleAVClamdStart, "/api/v1/av/clamd/start")
	if get.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET 应 405，实际 %d", get.Code)
	}
}

func TestAVInstallStatusEmpty(t *testing.T) {
	s := newSettingsTestServer(t)
	rec := getJSON(t, s.handleAVInstallStatus, "/api/v1/av/install/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("install/status 应 200，实际 %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"job":null`) {
		t.Fatalf("没有安装任务时应返回 job:null：%s", rec.Body.String())
	}
}

func TestAVQuarantineLifecycle(t *testing.T) {
	s := newSettingsTestServer(t)
	q := av.Quarantine{Dir: s.Paths.QuarDir}

	src := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(src, []byte("eicar-test"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := q.Add(av.Hit{Path: src, Signature: "Test-Sig", Engine: "test"}, "quarantine", "")
	if err != nil {
		t.Fatal(err)
	}

	rec := getJSON(t, s.handleQuarantine, "/api/v1/av/quarantine")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET quarantine 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var list quarantineView
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 1 || len(list.Findings) != 1 || list.Findings[0].ID != f.ID {
		t.Fatalf("隔离区列表不对: %+v", list)
	}

	if rec := postJSON(t, s.handleQuarantineRestore, `{"id":"../etc"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("路径穿越 id 应 400，实际 %d", rec.Code)
	}
	rec = postJSON(t, s.handleQuarantineRestore, `{"id":"`+f.ID+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("还原应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if b, err := os.ReadFile(src); err != nil || string(b) != "eicar-test" {
		t.Fatalf("还原内容不对: %q err=%v", string(b), err)
	}

	// 再造一条用于永久删除：必须先带 confirm=PURGE。
	src2 := filepath.Join(t.TempDir(), "sample2.bin")
	if err := os.WriteFile(src2, []byte("eicar-test-2"), 0o644); err != nil {
		t.Fatal(err)
	}
	f2, err := q.Add(av.Hit{Path: src2, Signature: "Test-Sig", Engine: "test"}, "quarantine", "")
	if err != nil {
		t.Fatal(err)
	}
	if rec := postJSON(t, s.handleQuarantinePurge, `{"id":"`+f2.ID+`"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("缺少 confirm 的 purge 应 400，实际 %d", rec.Code)
	}
	rec = postJSON(t, s.handleQuarantinePurge, `{"id":"`+f2.ID+`","confirm":"PURGE"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("带 confirm 的 purge 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := q.Get(f2.ID); err == nil {
		t.Fatal("purge 后记录应不存在")
	}
}

// waitJob 轮询异步任务直到结束；超时直接失败，避免测试挂死。
func waitJob(t *testing.T, h http.HandlerFunc, id string) jobState {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		rec := getJSON(t, h, "/x?id="+id)
		if rec.Code != http.StatusOK {
			t.Fatalf("查询任务应 200，实际 %d: %s", rec.Code, rec.Body.String())
		}
		var resp struct {
			Job *jobState `json:"job"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Job == nil {
			t.Fatal("任务不存在")
		}
		if resp.Job.Status != jobRunning {
			return *resp.Job
		}
		if time.Now().After(deadline) {
			t.Fatal("等待任务超时")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
