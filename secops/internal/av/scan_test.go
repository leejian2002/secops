package av

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"secops/internal/config"
)

// TestBoundedEngineOutput 保证扫描器输出不会把一条审计记录撑到几十 MB。
func TestBoundedEngineOutput(t *testing.T) {
	if got := boundedEngineOutput("  ok  "); got != "ok" {
		t.Fatalf("短输出应原样返回（去空白），得到 %q", got)
	}
	long := strings.Repeat("错误", 5000)
	got := boundedEngineOutput(long)
	if !strings.Contains(got, "已截断") {
		t.Fatalf("超长输出应标注截断: %q", got[:80])
	}
	if len(got) > maxEngineOutput+200 {
		t.Fatalf("截断后仍过长: %d", len(got))
	}
	if !utf8.ValidString(got) {
		t.Fatal("截断破坏了 UTF-8")
	}
}

func TestCollectFilesFilters(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	old := now.Add(-2 * time.Hour)

	write := func(rel string, data []byte, mtime time.Time) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		return p
	}

	fresh := write("new.bin", []byte("new"), now)
	write("old.bin", []byte("old"), old)
	write("excluded/skip.bin", []byte("skip"), now)
	write("big.bin", make([]byte, 2*1024*1024), now)
	link := filepath.Join(root, "link.bin")
	if err := os.Symlink(fresh, link); err == nil {
		// 符号链接不应被收集
	} else {
		t.Log("环境不支持符号链接，跳过该断言")
	}

	files, truncated, errs := CollectFiles([]string{root},
		[]string{filepath.Join(root, "excluded")}, now.Add(-time.Hour), 1)
	if truncated {
		t.Fatal("不应触发候选上限")
	}
	if len(errs) != 0 {
		t.Fatalf("不应有遍历错误: %v", errs)
	}
	if len(files) != 1 || files[0] != fresh {
		t.Fatalf("只应收集 new.bin，实际 %v", files)
	}
}

func TestHandleHitsQuarantineAndDelete(t *testing.T) {
	dir := t.TempDir()
	q := Quarantine{Dir: filepath.Join(dir, "q")}
	bad := filepath.Join(dir, "bad.bin")
	if err := os.WriteFile(bad, []byte("evil"), 0o600); err != nil {
		t.Fatal(err)
	}
	disp := HandleHits([]Hit{{Path: bad, Signature: "Test.EICAR", Engine: "unit"}}, "quarantine", false, q, nil, "test")
	if len(disp.Findings) != 1 || disp.Findings[0].ID == "" {
		t.Fatalf("应隔离一条，实际 %+v", disp)
	}
	if _, err := os.Stat(bad); !os.IsNotExist(err) {
		t.Fatal("原文件应已被移走")
	}

	bad2 := filepath.Join(dir, "bad2.bin")
	if err := os.WriteFile(bad2, []byte("evil2"), 0o600); err != nil {
		t.Fatal(err)
	}
	// dry-run 不得产生副作用
	disp = HandleHits([]Hit{{Path: bad2, Signature: "S", Engine: "unit"}}, "delete", true, q, nil, "test")
	if len(disp.Deleted) != 0 || len(disp.Handled) != 1 || disp.Handled[0].Action != "delete" {
		t.Fatalf("dry-run 结果异常: %+v", disp)
	}
	if _, err := os.Stat(bad2); err != nil {
		t.Fatal("dry-run 不应删除文件")
	}
	disp = HandleHits([]Hit{{Path: bad2, Signature: "S", Engine: "unit"}}, "delete", false, q, nil, "test")
	if len(disp.Deleted) != 1 {
		t.Fatalf("应删除一条: %+v", disp)
	}
	if _, err := os.Stat(bad2); !os.IsNotExist(err) {
		t.Fatal("文件应已被删除")
	}
}

func TestScanArgsClamdscanOnlySupportedFlags(t *testing.T) {
	args := scanArgs(Engine{Kind: "clamdscan"}, true, []string{"/proc"}, 100)
	for _, a := range args {
		if strings.HasPrefix(a, "--recursive") || strings.HasPrefix(a, "--exclude-dir") ||
			strings.HasPrefix(a, "--max-filesize") {
			t.Fatalf("clamdscan 不支持参数 %q（1.5.4 会直接报错）", a)
		}
	}
}

func TestWriteFileListAppliesExcludes(t *testing.T) {
	root := t.TempDir()
	keep := filepath.Join(root, "keep.bin")
	skipDir := filepath.Join(root, "skip")
	if err := os.MkdirAll(skipDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skipDir, "bad.bin"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	count, truncated, errs := writeFileList([]string{root}, []string{skipDir}, time.Time{}, 0, &b)
	if truncated || len(errs) != 0 {
		t.Fatalf("不应截断/报错: %v %v", truncated, errs)
	}
	if count != 1 || !strings.Contains(b.String(), keep) || strings.Contains(b.String(), "bad.bin") {
		t.Fatalf("清单内容错误 count=%d: %s", count, b.String())
	}
}

func TestSendAlertWebhook(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Notify.Webhook = srv.URL
	cfg.AV.AlertChannels = nil
	if chs := AlertChannels(cfg); len(chs) != 1 || chs[0] != "webhook" {
		t.Fatalf("应自动选择 webhook，实际 %v", chs)
	}
	chans, err := SendAlert(cfg, "测试告警", "body-内容")
	if err != nil {
		t.Fatalf("发送失败: %v", err)
	}
	if chans["webhook"] == "" {
		t.Fatalf("缺少 webhook 通道结果: %v", chans)
	}
	if len(body) == 0 {
		t.Fatal("webhook 未收到内容")
	}
	// payload 至少包含标题与正文
	text := string(body)
	if !strings.Contains(text, "测试告警") || !strings.Contains(text, "body-内容") {
		t.Fatalf("webhook 内容不含告警正文: %s", text)
	}
	// 即时告警没有报告窗口，不应出现 0001-01-01 的空 window
	if strings.Contains(text, `"window"`) {
		t.Fatalf("告警 payload 不应包含 window: %s", text)
	}
}

func TestAlertChannelsExplicit(t *testing.T) {
	cfg := config.Default()
	cfg.AV.AlertChannels = []string{"mail", "webhook", "mail"}
	chs := AlertChannels(cfg)
	if len(chs) != 2 || chs[0] != "mail" || chs[1] != "webhook" {
		t.Fatalf("应去重并保持顺序，实际 %v", chs)
	}
}
