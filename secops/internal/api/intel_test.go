package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"secops/internal/audit"
	"secops/internal/config"
)

// newIntelTestServer 造一个只含一个情报源的 Server，源地址指向本地 httptest。
func newIntelTestServer(t *testing.T, body string, extraHeaders map[string]string) (*Server, *map[string]string) {
	t.Helper()
	got := map[string]string{}
	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got["Key"] = r.Header.Get("Key")
		got["Accept"] = r.Header.Get("Accept")
		for k := range extraHeaders {
			w.Header().Set(k, extraHeaders[k])
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(feedSrv.Close)

	cfg := config.Default()
	cfg.Rebase(t.TempDir())
	cfg.Intel.Feeds = []config.Feed{{
		Name:               "test-feed",
		URL:                feedSrv.URL,
		License:            "test",
		RegisterURL:        "https://example.com/register",
		AuthHeader:         "Key",
		Accept:             "text/plain",
		Enabled:            false,
		MinIntervalMinutes: 60,
	}}
	p := cfg.Paths()
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	lg, err := audit.Open(p.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Cfg: cfg, Paths: p, Log: lg}
	return s, &got
}

func postJSON(t *testing.T, h http.HandlerFunc, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func TestIntelKeySaveAndNoLeak(t *testing.T) {
	s, _ := newIntelTestServer(t, "1.1.1.1\n2.2.2.2\n", nil)
	const key = "0123456789abcdef0123456789abcdef01234567"

	rec := postJSON(t, s.handleIntelKey, `{"name":"test-feed","auth_key":"`+key+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("保存 key 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), key) {
		t.Fatal("响应里出现了完整 key —— 必须只回显尾 4 位")
	}
	if !strings.Contains(rec.Body.String(), "****4567") {
		t.Fatalf("响应应带掩码尾 4 位：%s", rec.Body.String())
	}

	// 落盘后再读，确认存的是 key 本身（否则重启就失效）
	rt, err := config.LoadRuntimeFeeds(s.Paths.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if rt.Feeds["test-feed"].AuthKey != key {
		t.Fatal("覆盖文件里应保存完整 key")
	}
	// 填了 key 默认启用
	if !s.Cfg.Intel.Feeds[0].Enabled {
		t.Fatal("回填 key 后应自动启用")
	}
}

func TestIntelKeyRejectsBadKey(t *testing.T) {
	s, _ := newIntelTestServer(t, "1.1.1.1\n", nil)
	rec := postJSON(t, s.handleIntelKey, `{"name":"test-feed","auth_key":"bad key"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("带空格的 key 应拒绝，实际 %d", rec.Code)
	}
	if s.Cfg.Intel.Feeds[0].AuthKey != "" {
		t.Fatal("被拒绝的 key 不应写入内存")
	}
}

func TestIntelSyncEndToEnd(t *testing.T) {
	s, hdr := newIntelTestServer(t, "1.1.1.1\n2.2.2.2\n2606:4700::1\n10.0.0.5\n", nil)
	const key = "0123456789abcdef0123456789abcdef01234567"
	if rec := postJSON(t, s.handleIntelKey, `{"name":"test-feed","auth_key":"`+key+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("保存 key 失败: %s", rec.Body.String())
	}

	rec := postJSON(t, s.handleIntelSync, `{"name":"test-feed"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("同步应成功，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Result struct {
			Kept  int `json:"kept"`
			Added int `json:"added"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	// 2 个公网 v4 + 1 个公网 v6；10.0.0.5 是保留段，必须被清洗掉
	if resp.Result.Kept != 3 {
		t.Fatalf("应保留 3 条（内网被清洗），实际 %d", resp.Result.Kept)
	}

	// 头必须按 feed 声明发出去
	if h := (*hdr)["Key"]; h != key {
		t.Fatalf("应发 Key 头，实际 %q", h)
	}
	if h := (*hdr)["Accept"]; h != "text/plain" {
		t.Fatalf("应要 text/plain，实际 %q", h)
	}

	// 立刻再同步一次：必须被最小间隔挡住，否则会白烧对方配额
	rec = postJSON(t, s.handleIntelSync, `{"name":"test-feed"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("重复同步应 409，实际 %d: %s", rec.Code, rec.Body.String())
	}
}

func TestIntelSyncRefusesWithoutKey(t *testing.T) {
	s, _ := newIntelTestServer(t, "1.1.1.1\n", nil)
	s.Cfg.Intel.Feeds[0].Enabled = true // 启用但没 key
	rec := postJSON(t, s.handleIntelSync, `{"name":"test-feed"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("没 key 应拒绝，实际 %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "去注册") {
		t.Fatalf("报错应告诉用户先去注册：%s", rec.Body.String())
	}
}
