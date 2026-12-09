package policy

import (
	"path/filepath"
	"testing"
)

func TestApplyOverlayAddsOnlyTightening(t *testing.T) {
	spec := Spec{Allow: []string{"203.0.113.7/32"}, Docker: DockerSpec{Ifaces: []string{"docker0"}}}
	ov := Overlay{
		DenyPorts:    []PortDenySpec{{Port: 6379, Proto: "tcp"}},
		AllowPorts:   []PortAllowSpec{{Port: 22, CIDRs: []string{"10.0.0.0/8"}}},
		ExtraIfaces:  []string{"br-1a2b", "docker0"},
		EnableDocker: true,
	}
	out := ApplyOverlay(spec, ov)
	if len(out.DenyPorts) != 1 || len(out.AllowPorts) != 1 {
		t.Fatalf("端口增量未叠加: %+v", out)
	}
	if len(out.Allow) != 1 {
		t.Error("overlay 不应改动 allow 全局白名单")
	}
	if out.AllowOnly != spec.AllowOnly {
		t.Error("overlay 不得改动 allow_only（必须由人决定）")
	}
	if len(out.Docker.Ifaces) != 2 || out.Docker.Ifaces[0] != "docker0" || out.Docker.Ifaces[1] != "br-1a2b" {
		t.Errorf("网桥合并应去重并保序: %v", out.Docker.Ifaces)
	}
	if !out.Docker.Enabled {
		t.Error("加网桥后 docker 段应启用")
	}
	// 原 spec 不应被修改
	if len(spec.DenyPorts) != 0 {
		t.Error("ApplyOverlay 修改了入参（共享切片）")
	}
}

func TestOverlayRoundTripAndLoadMerged(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "fw.json")
	if err := writeSpec(base, `{"table":"secops","allow":["203.0.113.7/32"],"manual_deny":[],"geo":[],"allow_only":false}`); err != nil {
		t.Fatal(err)
	}
	op := OverlayPath(dir)
	ov := Overlay{DenyPorts: []PortDenySpec{{Port: 6379, Proto: "tcp", Note: "test"}}}
	if err := SaveOverlay(op, ov); err != nil {
		t.Fatal(err)
	}
	got, err := LoadOverlay(op)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.DenyPorts) != 1 {
		t.Fatalf("overlay 往返失败: %+v", got)
	}
	merged, err := LoadMerged(base, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.DenyPorts) != 1 || merged.DenyPorts[0].Port != 6379 {
		t.Errorf("LoadMerged 未叠加: %+v", merged)
	}
	if len(merged.Allow) != 1 {
		t.Error("base 的 allow 丢了")
	}
}

func TestLoadOverlayMissingIsEmpty(t *testing.T) {
	ov, err := LoadOverlay(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatalf("文件不存在不应报错: %v", err)
	}
	if len(ov.DenyPorts) != 0 {
		t.Error("应为空 overlay")
	}
}
