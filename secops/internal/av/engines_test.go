package av

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseYaraHits(t *testing.T) {
	out := strings.Join([]string{
		"SECOPS_Webshell_PHP_Eval_Request /var/www/html/shell.php",
		"ns:SECOPS_Webshell_JSP_Runtime_Exec /opt/tomcat/webapps/a.jsp",
		"weird /var/www/html/with space.php",
		"/etc/rules/x.yar(3): error: syntax error",
		"warning: rule is slow",
		"",
	}, "\n")
	hits := parseYaraHits(out)
	if len(hits) != 3 {
		t.Fatalf("应解析 3 条命中，实际 %d：%+v", len(hits), hits)
	}
	if hits[0].Signature != "SECOPS_Webshell_PHP_Eval_Request" || hits[0].Path != "/var/www/html/shell.php" {
		t.Fatalf("第一条解析不对：%+v", hits[0])
	}
	if hits[0].Engine != "yara" {
		t.Fatalf("命中必须标明来自 yara 引擎：%+v", hits[0])
	}
	if hits[1].Signature != "ns:SECOPS_Webshell_JSP_Runtime_Exec" {
		t.Fatalf("命名空间前缀应保留：%+v", hits[1])
	}
	if hits[2].Path != "/var/www/html/with space.php" {
		t.Fatalf("含空格路径应保留：%+v", hits[2])
	}
}

func TestCompileErrorLine(t *testing.T) {
	out := "scanning /dev/null\n/etc/secops/rules/bad.yar(12): error: syntax error, unexpected identifier\n"
	got := compileErrorLine(out)
	if !strings.Contains(got, "bad.yar") || !strings.Contains(got, "第 12 行") {
		t.Fatalf("编译错误必须带文件与行号：%q", got)
	}
	if !strings.Contains(got, "syntax error") {
		t.Fatalf("应保留原因：%q", got)
	}
	if compileErrorLine("all good") != "" {
		t.Fatal("没有错误时不应返回内容")
	}
}

func TestFilterYaraHits(t *testing.T) {
	hits := []Hit{
		{Path: "/tmp/a.php", Engine: "yara"},
		{Path: "/tmp/b.php", Engine: "yara"},
	}
	got := filterYaraHits(hits, []string{"/tmp/b.php"})
	if len(got) != 1 || got[0].Path != "/tmp/b.php" {
		t.Fatalf("应只保留清单内文件：%+v", got)
	}
}

func TestMergeHits(t *testing.T) {
	clam := []Hit{{Path: "/tmp/x", Signature: "Eicar-Test-Signature", Engine: "clamdscan"}}
	yar := []Hit{
		{Path: "/tmp/x", Signature: "SECOPS_Webshell_PHP_Eval_Request", Engine: "yara"},
		{Path: "/tmp/x", Signature: "SECOPS_Webshell_PHP_Eval_Request", Engine: "yara"},
	}
	got := mergeHits(clam, yar)
	if len(got) != 2 {
		t.Fatalf("应合并两个引擎的命中并去重，实际 %d：%+v", len(got), got)
	}
	if got[0].Engine != "clamdscan" || got[1].Engine != "yara" {
		t.Fatalf("引擎标记丢失：%+v", got)
	}
}

func TestThrottleMergesAndDrops(t *testing.T) {
	th := newThrottle(500*time.Millisecond, 2)
	now := time.Now()
	if th.Offer("/tmp/a", now) {
		t.Fatal("首次事件不应被丢弃")
	}
	if th.Offer("/tmp/a", now.Add(100*time.Millisecond)) {
		t.Fatal("同一文件重复事件应合并而不是丢弃")
	}
	if got := th.Due(now.Add(200*time.Millisecond), 10); len(got) != 0 {
		t.Fatalf("合并窗口未到不应取出：%v", got)
	}
	if got := th.Due(now.Add(time.Second), 10); len(got) != 1 || got[0] != "/tmp/a" {
		t.Fatalf("窗口到期应取出：%v", got)
	}
	_ = th.Offer("/tmp/b", now)
	_ = th.Offer("/tmp/c", now)
	if !th.Offer("/tmp/d", now) {
		t.Fatal("队列满时应丢弃并返回 true")
	}
	if th.dropped != 1 {
		t.Fatalf("应记录丢弃计数，实际 %d", th.dropped)
	}
}

func TestBuildInotifyExclude(t *testing.T) {
	re := BuildInotifyExclude([]string{"/proc", "/var/lib/secops", "/tmp/a.b"})
	if !strings.HasPrefix(re, "^(") {
		t.Fatalf("应是锚定正则：%q", re)
	}
	if !strings.Contains(re, `/proc(/|$)`) {
		t.Fatalf("应包含 /proc 的目录边界：%q", re)
	}
	if !strings.Contains(re, `/tmp/a\.b(/|$)`) {
		t.Fatalf("正则元字符应被转义：%q", re)
	}
	if BuildInotifyExclude(nil) != "" {
		t.Fatal("没有排除项时应返回空串")
	}
}

func TestClassifyLMDUpdate(t *testing.T) {
	cases := []struct {
		out  string
		want string
	}{
		{"curl: (6) Could not resolve host: rfxn.com", "network"},
		{"Signature verification failed: md5 mismatch", "verify"},
	}
	for _, tc := range cases {
		kind, msg := classifyLMDUpdate(tc.out, nil)
		if kind != tc.want || msg == "" {
			t.Fatalf("%q 应归类为 %s，实际 %q/%q", tc.out, tc.want, kind, msg)
		}
	}
	if kind, _ := classifyLMDUpdate("all done", nil); kind != "" {
		t.Fatalf("正常输出不应报错，实际 %q", kind)
	}
}

func TestScanLMDSigsAndLink(t *testing.T) {
	sigDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sigDir, "rfxn.ndb"), []byte("a:b:c\n# comment\n\nd:e:f\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sigDir, "rfxn.hdb"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sigDir, "README.txt"), []byte("ignore me"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, entries, last := scanLMDSigs(sigDir)
	if files != 2 || entries != 3 {
		t.Fatalf("签名文件/条数统计不对：files=%d entries=%d", files, entries)
	}
	if last.IsZero() {
		t.Fatal("应记录最近更新时间")
	}

	if runtime.GOOS == "windows" {
		t.Skip("Windows 上普通用户无法创建符号链接")
	}
	clamDir := t.TempDir()
	linked, errs := LinkLMDSigs(sigDir, clamDir)
	if len(errs) != 0 || linked != 2 {
		t.Fatalf("应链接 2 个文件，实际 %d，错误 %v", linked, errs)
	}
	if countLMDLinks(clamDir) != 2 {
		t.Fatalf("clamd 目录下应有 2 个 lmd_* 链接")
	}
	// maldet install.sh 可能已把同名签名放进病毒库目录：同名同大小应视为已加载，不重复建链。
	clamDir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(clamDir2, "rfxn.ndb"), []byte("a:b:c\n# comment\n\nd:e:f\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linked2, errs2 := LinkLMDSigs(sigDir, clamDir2)
	if len(errs2) != 0 || linked2 != 2 {
		t.Fatalf("已存在的同名签名应计入已加载：linked=%d errs=%v", linked2, errs2)
	}
	if countLMDLinks(clamDir2) != 2 {
		t.Fatalf("应识别 rfxn.ndb + lmd_rfxn.hdb 共 2 个：%d", countLMDLinks(clamDir2))
	}
	// 再跑一次应幂等，不报"文件已存在"。
	if again, errs2 := LinkLMDSigs(sigDir, clamDir); again != 2 || len(errs2) != 0 {
		t.Fatalf("重复链接应幂等：%d %v", again, errs2)
	}
}

func TestResolveYaraOff(t *testing.T) {
	e, note := ResolveYara("off", "", nil)
	if e != nil || !strings.Contains(note, "off") {
		t.Fatalf("off 应返回 nil 并说明：%v %q", e, note)
	}
}

// TestHandleHitsSameFileTwice 复现"同一文件被 ClamAV 与 YARA 同时命中"：
// 只处置一次，第二条不能因为文件已被搬走而报假错误。
func TestHandleHitsSameFileTwice(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "shell.php")
	if err := os.WriteFile(target, []byte("<?php eval($_POST['c']); ?>"), 0o600); err != nil {
		t.Fatal(err)
	}
	q := Quarantine{Dir: filepath.Join(dir, "quar")}
	hits := []Hit{
		{Path: target, Signature: "{HEX}php.generic", Engine: "clamdscan"},
		{Path: target, Signature: "SECOPS_Webshell_PHP_Eval_Request", Engine: "yara"},
		{Path: target, Signature: "SECOPS_Webshell_ChinaChopper", Engine: "yara"},
	}
	disp := HandleHits(hits, "quarantine", false, q, nil, "test")
	if len(disp.Findings) != 1 {
		t.Fatalf("应只隔离一次，实际 %d", len(disp.Findings))
	}
	if len(disp.Errors) != 0 {
		t.Fatalf("第二条命中不应产生错误：%v", disp.Errors)
	}
	if len(disp.Handled) != 3 {
		t.Fatalf("三条命中都应出现在报告里，实际 %d", len(disp.Handled))
	}
	if !strings.Contains(disp.Handled[1].Note, "已被前一条命中处置") {
		t.Fatalf("重复命中应给出说明：%+v", disp.Handled[1])
	}
}
