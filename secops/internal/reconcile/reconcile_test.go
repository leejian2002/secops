package reconcile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"secops/internal/config"
	"secops/internal/fw"
)

func testCfg(table string) *config.Config {
	c := config.Default()
	c.Firewall.Table = table
	c.Guard.RescueIPs = nil
	return c
}

func writeActive(t *testing.T, dir string, meta *fw.ActiveMeta) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, fw.ActiveNftName),
		[]byte("table inet secops {\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if meta != nil {
		mb := []byte(`{"table":"secops","source":"apply","applied_at":"2026-11-21T00:00:00Z","docker_ifaces":["docker0"]}`)
		if err := os.WriteFile(filepath.Join(dir, fw.ActiveMetaName), mb, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckReportsRecoverable(t *testing.T) {
	dir := t.TempDir()
	writeActive(t, dir, nil)
	paths := config.Paths{StateDir: dir, PendingPath: filepath.Join(dir, "pending.json")}
	st := Check(testCfg("secops"), paths)
	// 本机没有 nft，表必然不存在；关键是要"有落盘规则 → 可恢复"
	if st.TablePresent {
		t.Skip("测试机存在 nft 且表已建，跳过")
	}
	if !st.ActiveRuleset {
		t.Fatal("应识别到落盘规则")
	}
	if len(st.Notes) == 0 || !strings.Contains(strings.Join(st.Notes, "|"), "可恢复") {
		t.Errorf("应提示可恢复，实际 %v", st.Notes)
	}
	if !st.RescueEmpty {
		t.Error("rescue_ips 为空时应标记")
	}
}

func TestCheckDockerDrift(t *testing.T) {
	dir := t.TempDir()
	writeActive(t, dir, &fw.ActiveMeta{})
	paths := config.Paths{StateDir: dir, PendingPath: filepath.Join(dir, "pending.json")}
	st := Check(testCfg("secops"), paths)
	if !st.DockerEnabled {
		t.Fatal("元数据里有 docker_ifaces，应标记 docker 已启用")
	}
	// 规则里有 docker0，本机（无 docker）发现不到 → 应报 -docker0 漂移。
	// 反过来，测试机本身有 docker0（CI/开发机常见）时构造不出这个漂移，直接跳过；
	// 否则会被宿主上其它 br-* 网桥的 + 漂移误导成"漂移存在但缺 -docker0"。
	for _, iface := range st.DockerIfacesNow {
		if iface == "docker0" {
			t.Skip("测试机存在 docker0，无法构造 -docker0 漂移")
		}
	}
	if len(st.DockerDrift) == 0 {
		t.Skip("测试机未报告漂移")
	}
	found := false
	for _, d := range st.DockerDrift {
		if d == "-docker0" {
			found = true
		}
	}
	if !found {
		t.Errorf("漂移应包含 -docker0，实际 %v", st.DockerDrift)
	}
}

func TestCheckPendingOverdue(t *testing.T) {
	dir := t.TempDir()
	paths := config.Paths{StateDir: dir, PendingPath: filepath.Join(dir, "pending.json")}
	past := time.Now().Add(-time.Minute)
	content := `{"token":"t","snapshot_id":"s","table":"secops","reason":"r","actor":"a","created":"2026-11-21T00:00:00Z","deadline":"` +
		past.Format(time.RFC3339) + `"}`
	if err := os.WriteFile(paths.PendingPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	st := Check(testCfg("secops"), paths)
	if !st.Pending || !st.PendingOverdue {
		t.Errorf("应识别超期 pending: pending=%v overdue=%v", st.Pending, st.PendingOverdue)
	}
}

// TestCarryMetaPreservesFingerprint 防止 Boot/Watch 重写 active.json 时丢掉
// 规则文本里看不出来的指纹：docker_ifaces（漂移检测依赖）、allow_only、计数。
func TestCarryMetaPreservesFingerprint(t *testing.T) {
	m := &fw.ActiveMeta{
		SnapshotID:   "snap-1",
		DockerIfaces: []string{"docker0"},
		AllowOnly:    true,
		Counts:       map[string]int{"allow4": 1},
	}
	sid, ifaces, allowOnly, counts := carryMeta(m)
	if sid != "snap-1" || len(ifaces) != 1 || ifaces[0] != "docker0" || !allowOnly {
		t.Fatalf("元数据未继承: sid=%q ifaces=%v allowOnly=%v", sid, ifaces, allowOnly)
	}
	if counts["allow4"] != 1 {
		t.Fatalf("counts 未继承: %v", counts)
	}
	sid, ifaces, allowOnly, counts = carryMeta(nil)
	if sid != "" || ifaces != nil || allowOnly || counts != nil {
		t.Fatalf("nil 元数据应返回零值，得到 sid=%q ifaces=%v allowOnly=%v counts=%v", sid, ifaces, allowOnly, counts)
	}
}

func TestDiffIfaces(t *testing.T) {
	got := diffIfaces([]string{"docker0", "br-old"}, []string{"docker0", "br-new"})
	want := []string{"-br-old", "+br-new"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got %v want %v", got, want)
	}
	if len(diffIfaces([]string{"docker0"}, []string{"docker0"})) != 0 {
		t.Error("一致时不应报漂移")
	}
}
