package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
