package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"secops/internal/config"
	"secops/internal/f2b"
	"secops/internal/rulefactory"
)

func testDraftJSON(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"kind":        "fail2ban_filter",
		"name":        "secops-ai-nginx-scan",
		"log_source":  "nginx",
		"log_path":    "/var/log/nginx/access.log",
		"failregex":   `^<HOST> - - \[.*\] "GET /wp-login\.php HTTP/[0-9.]+" (?:404|403)`,
		"datepattern": `^[^\[]*\[({DATE})`,
		"jail":        map[string]any{"maxretry": 5, "findtime": 600, "bantime": 3600, "port": "http,https"},
		"rationale":   "检测 wp-login 探测请求，只匹配 4xx",
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func enableAITestConfig(t *testing.T, s *Server, baseURL string) {
	t.Helper()
	s.Cfg.AI.Enabled = true
	s.Cfg.AI.Protocol = "openai"
	s.Cfg.AI.BaseURL = baseURL
	s.Cfg.AI.Endpoint = ""
	s.Cfg.AI.Models = []string{"stub-model"}
	s.Cfg.AI.Model = "stub-model"
	s.Cfg.AI.KeyRuntime = "stub-key"
	s.Cfg.AI.TimeoutSeconds = 5
	s.Cfg.AI.MaxTokens = 1024
}

func TestAIDraftValidation(t *testing.T) {
	s := newAITestServer(t)
	rec := postJSON(t, s.handleAIDrafts, `{"log_sources":["/var/log/nginx/access.log"]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "未启用") {
		t.Fatalf("AI 未启用时应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}

	enableAITestConfig(t, s, "https://example.com/v1")
	bad := []string{
		`{}`,
		`{"log_sources":["etc/passwd"]}`,
		`{"log_sources":["/var/log/../etc/passwd"]}`,
		`{"log_sources":["/etc/passwd"]}`,
		`{"log_sources":["/var/log/a","/var/log/b","/var/log/c","/var/log/d","/var/log/e","/var/log/f","/var/log/g","/var/log/h","/var/log/i"]}`,
		`{"log_sources":["/var/log/a"],"top_clusters":101}`,
		`{"log_sources":["/var/log/a"],"max_lines":301}`,
		`{"log_sources":["/var/log/a"],"dry_run_log":"/etc/shadow"}`,
	}
	for _, body := range bad {
		if rec := postJSON(t, s.handleAIDrafts, body); rec.Code != http.StatusBadRequest {
			t.Fatalf("非法生成请求应 400，body=%s 实际 %d: %s", body, rec.Code, rec.Body.String())
		}
	}
}

func TestAIDraftGenerateAsyncAndList(t *testing.T) {
	draftJSON := testDraftJSON(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content, _ := json.Marshal(draftJSON)
		_, _ = w.Write([]byte(`{"model":"stub-model","usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18},` +
			`"choices":[{"message":{"role":"assistant","content":` + string(content) + `}}]}`))
	}))
	defer srv.Close()

	s := newAITestServer(t)
	enableAITestConfig(t, s, srv.URL)
	logText := strings.Join([]string{
		`1.2.3.4 - - "GET /wp-login.php HTTP/1.1" 404 12`,
		`2.2.2.2 - - "GET /wp-login.php HTTP/1.1" 404 12`,
		`3.3.3.3 - - "GET /index.html HTTP/1.1" 200 1024`,
	}, "\n")
	s.aiReadLog = func(p string, max int64) ([]byte, bool, error) { return []byte(logText), false, nil }
	gateCalls := 0
	s.aiDryRun = func(logPath, filterFile string) (f2b.DryRunResult, error) {
		gateCalls++
		if logPath != "/var/log/nginx/access.log" {
			t.Errorf("干跑应默认使用第一个日志源，实际 %s", logPath)
		}
		b, _ := os.ReadFile(filterFile)
		if !strings.Contains(string(b), "failregex = ^<HOST>") {
			t.Errorf("干跑 filter 内容错误:\n%s", b)
		}
		return f2b.DryRunResult{Matched: 3, Missed: 1}, nil
	}

	rec := postJSON(t, s.handleAIDrafts, `{"log_sources":["/var/log/nginx/access.log"],"hint":"只匹配探测"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("生成应 202，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var accepted struct {
		Job jobState `json:"job"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &accepted); err != nil {
		t.Fatal(err)
	}
	if accepted.Job.ID == "" {
		t.Fatalf("响应缺少任务 ID: %s", rec.Body.String())
	}

	var job jobState
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		j, ok := s.jobReg().get(accepted.Job.ID)
		if ok && j.Status != jobRunning {
			job = j
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job.Status != jobDone {
		t.Fatalf("任务未成功结束: %+v", job)
	}
	r, ok := job.Result.(rulefactory.Record)
	if !ok {
		t.Fatalf("任务结果类型错误: %T", job.Result)
	}
	if r.Status != rulefactory.StatusPending || r.Gate.Matched != 3 || r.TotalLines != 3 {
		t.Fatalf("草案内容错误: status=%s gate=%+v total=%d", r.Status, r.Gate, r.TotalLines)
	}
	if r.PromptTokens != 11 || r.CompletionTokens != 7 || r.TotalTokens != 18 {
		t.Fatalf("token 用量未落记录: %+v", r)
	}
	if r.Model != "stub-model" || r.DurationMS < 0 {
		t.Fatalf("模型/耗时未落记录: %+v", r)
	}
	if gateCalls != 1 {
		t.Fatalf("生成应干跑 1 次，实际 %d", gateCalls)
	}

	// 列表应能看到刚落盘的草案。
	list := getJSON(t, s.handleAIDrafts, "/api/v1/ai/drafts")
	if list.Code != http.StatusOK {
		t.Fatalf("列表应 200，实际 %d: %s", list.Code, list.Body.String())
	}
	var view struct {
		Items []aiDraftItem `json:"items"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if len(view.Items) != 1 || view.Items[0].ID != r.ID || view.Items[0].Status != rulefactory.StatusPending {
		t.Fatalf("列表内容错误: %+v", view.Items)
	}
	if view.Items[0].TotalTokens != 18 || view.Items[0].ClusterTotal != 2 {
		t.Fatalf("列表缺少 token/聚类统计: %+v", view.Items[0])
	}

	// 详情包含 filter 文本与 draft。
	detail := getJSON(t, s.handleAIDrafts, "/api/v1/ai/drafts?id="+r.ID)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "failregex") {
		t.Fatalf("详情应包含草案: %d %s", detail.Code, detail.Body.String())
	}
}

func TestAIDraftConfirmGuards(t *testing.T) {
	s := newAITestServer(t)
	now := time.Now().UTC()
	draft := rulefactory.Draft{
		Kind: rulefactory.KindFail2banFilter, Name: "secops-ai-test", LogSource: "nginx",
		LogPath: "/var/log/nginx/access.log",
	}
	mustSave := func(id, status string) {
		if err := rulefactory.SaveRecord(s.Paths.StateDir, rulefactory.Record{
			ID: id, CreatedAt: now, Status: status, Draft: draft,
			FilterText: "[Definition]\nfailregex = ^<HOST> - test\n",
		}); err != nil {
			t.Fatal(err)
		}
	}
	mustSave("pend-1", rulefactory.StatusPending)
	mustSave("shadow-1", rulefactory.StatusShadow)

	if rec := postJSON(t, s.handleAIDraftApprove, `{"id":"pend-1"}`); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "confirm") {
		t.Fatalf("approve 未确认应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, s.handleAIDraftApprove, `{"confirm":true}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("approve 缺 ID 应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	// 没有干跑日志时，复核必须先失败，绝不允许直接写 fail2ban。
	if rec := postJSON(t, s.handleAIDraftApprove, `{"id":"pend-1","confirm":true}`); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "干跑日志") {
		t.Fatalf("approve 复核失败应 409，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, s.handleAIDraftPromote, `{"id":"shadow-1","confirm":true}`); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "干跑日志") {
		t.Fatalf("promote 必须先复核，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, s.handleAIDraftPromote, `{"id":"nope","confirm":true}`); rec.Code != http.StatusConflict {
		t.Fatalf("不存在的草案应 409，实际 %d: %s", rec.Code, rec.Body.String())
	}

	rec := httptest.NewRequest(http.MethodGet, "/x", nil)
	rr := httptest.NewRecorder()
	s.handleAIDraftApprove(rr, rec)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("approve 只允许 POST，实际 %d", rr.Code)
	}
}

func TestAIDraftStatusAndPathValidation(t *testing.T) {
	s := newAITestServer(t)
	rec := getJSON(t, s.handleAIDraftStatus, "/api/v1/ai/drafts/status")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"job":null`) {
		t.Fatalf("无任务时应返回空 job，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if rec := getJSON(t, s.handleAIDraftStatus, "/api/v1/ai/drafts/status?id=nope"); rec.Code != http.StatusNotFound {
		t.Fatalf("未知任务应 404，实际 %d", rec.Code)
	}

	ok := []string{"/var/log/nginx/access.log", "/var/log/secure"}
	for _, p := range ok {
		if got, err := validateAILogPath(p); err != nil || got != p {
			t.Fatalf("%q 应通过校验: got=%q err=%v", p, got, err)
		}
	}
	bad := []string{"", "var/log/x", "/var/log/../etc/passwd", "/etc/passwd", "/var/log/a\nb"}
	for _, p := range bad {
		if _, err := validateAILogPath(p); err == nil {
			t.Fatalf("%q 应被拒绝", p)
		}
	}
}

func TestReadLogTail(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "big.log")
	if err := os.WriteFile(p, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, trunc, err := readLogTail(p, 4)
	if err != nil {
		t.Fatal(err)
	}
	if !trunc || string(b) != "6789" {
		t.Fatalf("应取末尾 4 字节，实际 trunc=%v b=%q", trunc, b)
	}
	b, trunc, err = readLogTail(p, 100)
	if err != nil || trunc || string(b) != "0123456789" {
		t.Fatalf("小文件应整读: trunc=%v b=%q err=%v", trunc, b, err)
	}
	if _, _, err := readLogTail(dir, 10); err == nil {
		t.Fatal("目录应被拒绝")
	}
}

// stubFail2banClient 创建跨平台 fail2ban-client 桩并注入 PATH。
func stubFail2banClient(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	var stub string
	if runtime.GOOS == "windows" {
		stub = "@exit /b 0\r\n"
		if err := os.WriteFile(filepath.Join(bin, "fail2ban-client.bat"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	} else {
		stub = "#!/bin/sh\nexit 0\n"
		if err := os.WriteFile(filepath.Join(bin, "fail2ban-client"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestConfirmDraftAPI(t *testing.T) {
	stubFail2banClient(t)
	s := newAITestServer(t)

	// 准备干跑日志文件。
	logDir := t.TempDir()
	dryLog := filepath.Join(logDir, "access.log")
	if err := os.WriteFile(dryLog, []byte(`1.2.3.4 - - "GET /wp-login.php HTTP/1.1" 404 12`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	draft := rulefactory.Draft{
		Kind: rulefactory.KindFail2banFilter, Name: "secops-ai-confirm-test",
		LogSource: "nginx", LogPath: "/var/log/nginx/access.log",
		Jail: rulefactory.Jail{MaxRetry: 5, FindTime: 600, BanTime: 3600},
	}
	if err := rulefactory.SaveRecord(s.Paths.StateDir, rulefactory.Record{
		ID: "confirm-1", CreatedAt: now, Status: rulefactory.StatusPending, Draft: draft,
		FilterText: "[Definition]\nfailregex = ^<HOST> - test\n",
		DryRunLog:  dryLog,
	}); err != nil {
		t.Fatal(err)
	}

	// 桩干跑函数，返回命中。
	s.aiDryRun = func(logPath, filterFile string) (f2b.DryRunResult, error) {
		return f2b.DryRunResult{Matched: 1, Missed: 0}, nil
	}

	rec := postJSON(t, s.handleAIDraftConfirm, `{"id":"confirm-1","shadow_minutes":30}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Record rulefactory.Record `json:"record"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Record.Status != rulefactory.StatusShadow {
		t.Fatalf("confirm 后状态应为 shadow，实际 %s", resp.Record.Status)
	}
	if resp.Record.ShadowUntil == nil {
		t.Fatal("confirm 后 ShadowUntil 不应为空")
	}
	if resp.Record.ApprovedAt == nil {
		t.Fatal("confirm 后 ApprovedAt 不应为空")
	}

	// 幂等：同一草案再次 confirm 应失败（已非 pending）。
	rec2 := postJSON(t, s.handleAIDraftConfirm, `{"id":"confirm-1","shadow_minutes":30}`)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("重复 confirm 应 409，实际 %d: %s", rec2.Code, rec2.Body.String())
	}
}

func TestPreprocessAPI(t *testing.T) {
	s := newAITestServer(t)

	// 准备日志文件。
	logDir := t.TempDir()
	logPath := filepath.Join(logDir, "access.log")
	logText := strings.Join([]string{
		`1.2.3.4 - - "GET /index.html HTTP/1.1" 200 1024`,
		`5.6.7.8 - - "GET /wp-login.php HTTP/1.1" 200 12`,
		`9.9.9.9 - - "GET /admin HTTP/1.1" 404 10`,
	}, "\n")
	if err := os.WriteFile(logPath, []byte(logText), 0o600); err != nil {
		t.Fatal(err)
	}

	// 无 filter 目录时，所有 HTTP 200 行都应保留。
	filterDir := filepath.Join(logDir, "filter.d")
	if err := os.MkdirAll(filterDir, 0o755); err != nil {
		t.Fatal(err)
	}

	rec := postJSON(t, s.handleAIPreprocess, fmt.Sprintf(`{"log_paths":[%q],"filter_dir":%q}`, logPath, filterDir))
	if rec.Code != http.StatusOK {
		t.Fatalf("preprocess 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Result rulefactory.PreprocessResult `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Result.TotalLines != 3 || resp.Result.HTTP200Lines != 2 {
		t.Fatalf("预处理统计错误: total=%d http200=%d", resp.Result.TotalLines, resp.Result.HTTP200Lines)
	}
	if len(resp.Result.Remaining) != 2 {
		t.Fatalf("无现有规则时应保留全部 200 行，实际 %d", len(resp.Result.Remaining))
	}
}

func TestScheduleAPI(t *testing.T) {
	s := newAITestServer(t)
	s.Cfg.AI.DailyAt = "03:30"
	s.Cfg.AI.LogSources = []config.AILogSource{
		{Name: "nginx", LogPath: "/var/log/nginx/access.log"},
	}

	rec := getJSON(t, s.handleAISchedule, "/api/v1/ai/schedule")
	if rec.Code != http.StatusOK {
		t.Fatalf("schedule 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Enabled    bool   `json:"enabled"`
		DailyAt    string `json:"daily_at"`
		LastRun    string `json:"last_run"`
		NextRun    string `json:"next_run"`
		LogSources int    `json:"log_sources"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Enabled {
		t.Fatal("DailyAt 已配置时应 enabled=true")
	}
	if resp.DailyAt != "03:30" {
		t.Fatalf("daily_at 应为 03:30，实际 %s", resp.DailyAt)
	}
	if resp.LogSources != 1 {
		t.Fatalf("log_sources 应为 1，实际 %d", resp.LogSources)
	}
	if resp.NextRun == "" {
		t.Fatal("next_run 不应为空")
	}
}
