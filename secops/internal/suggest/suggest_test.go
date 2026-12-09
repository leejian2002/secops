package suggest

import (
	"strings"
	"testing"
	"time"

	"secops/internal/docker"
	"secops/internal/policy"
)

func baseInfo() docker.Info {
	return docker.Info{
		Installed: true, Reachable: true, Containers: 3,
		Ifaces: []string{"docker0", "br-1a2b"},
		Published: []docker.Port{
			{Container: "web", HostIP: "0.0.0.0", HostPort: 8080, InnerPort: 80, Proto: "tcp", Public: true},
			{Container: "db", HostIP: "127.0.0.1", HostPort: 5432, InnerPort: 5432, Proto: "tcp", Public: false},
		},
	}
}

func TestScanFindsPublicPort(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	items := Scan(policy.Spec{}, baseInfo(), now)
	if len(items) != 1 {
		t.Fatalf("只应对 0.0.0.0:8080 提建议（127.0.0.1 的不算），实际 %d 条: %+v", len(items), items)
	}
	if items[0].Kind != KindPublicPort || items[0].Action.Type != ActionDenyPort || items[0].Action.Port != 8080 {
		t.Errorf("建议内容不对: %+v", items[0])
	}
	if items[0].Severity != "high" {
		t.Error("对外暴露应为 high")
	}
}

func TestScanSkipsCoveredAndStrictDocker(t *testing.T) {
	now := time.Now().UTC()
	spec := policy.Spec{DenyPorts: []policy.PortDenySpec{{Port: 8080, Proto: "tcp"}}}
	if items := Scan(spec, baseInfo(), now); len(items) != 0 {
		t.Errorf("已封禁端口不应再提示: %+v", items)
	}
	spec2 := policy.Spec{AllowPorts: []policy.PortAllowSpec{{Port: 8080, CIDRs: []string{"10.0.0.0/8"}}}}
	if items := Scan(spec2, baseInfo(), now); len(items) != 0 {
		t.Errorf("已限定来源的端口不应再提示: %+v", items)
	}
	// docker 段 + allow_only 已经收紧入向，避免重复噪音
	spec3 := policy.Spec{AllowOnly: true, Docker: policy.DockerSpec{Enabled: true, Ifaces: []string{"docker0", "br-1a2b"}}}
	for _, it := range Scan(spec3, baseInfo(), now) {
		if it.Kind == KindPublicPort {
			t.Errorf("严格容器模式不应再提示端口: %+v", it)
		}
	}
}

func TestScanHostNetworkAndCNI(t *testing.T) {
	info := baseInfo()
	info.HostNetwork = []string{"legacy-app"}
	info.CNIIfaces = []string{"cni0", "flannel.1"}
	items := Scan(policy.Spec{DenyPorts: []policy.PortDenySpec{{Port: 8080, Proto: "tcp"}}}, info, time.Now().UTC())
	var kinds []string
	for _, it := range items {
		kinds = append(kinds, it.Kind)
		if it.Action.Type != ActionManual {
			t.Errorf("%s 类建议必须是 manual（不能一键改）: %+v", it.Kind, it)
		}
	}
	joined := strings.Join(kinds, ",")
	if !strings.Contains(joined, KindHostNetwork) || !strings.Contains(joined, KindCNIIface) {
		t.Errorf("缺少 host/CNI 建议: %v", kinds)
	}
}

func TestScanNewIfaceOnlyWhenDockerEnabled(t *testing.T) {
	now := time.Now().UTC()
	spec := policy.Spec{Docker: policy.DockerSpec{Enabled: true, Ifaces: []string{"docker0"}}}
	items := Scan(spec, baseInfo(), now)
	found := false
	for _, it := range items {
		if it.Kind == KindNewIface && it.Action.Iface == "br-1a2b" {
			found = true
		}
	}
	if !found {
		t.Errorf("应提示未纳入的 br-1a2b: %+v", items)
	}
	// 未开启 docker 段时不提网桥（端口建议已覆盖主要风险）
	spec2 := policy.Spec{}
	for _, it := range Scan(spec2, baseInfo(), now) {
		if it.Kind == KindNewIface {
			t.Error("未启用 docker 段不应提示网桥")
		}
	}
}

func TestMergeKeepsDecisionsAndDropsResolved(t *testing.T) {
	t0 := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	fresh := Scan(policy.Spec{}, baseInfo(), t0)
	old := Store{Version: 1, Items: []Item{
		{ID: fresh[0].ID, Kind: KindPublicPort, Status: StatusAccepted, FirstSeen: t0.Add(-time.Hour), LastSeen: t0},
		{ID: "gone", Kind: KindPublicPort, Status: StatusOpen, FirstSeen: t0, LastSeen: t0},
	}}
	m := Merge(old, fresh, t0)
	if len(m.Items) != 1 {
		t.Fatalf("应只保留 1 条，实际 %+v", m.Items)
	}
	if m.Items[0].Status != StatusAccepted {
		t.Error("已接受状态必须保留，否则会重复打扰")
	}
	if !m.Items[0].FirstSeen.Equal(t0.Add(-time.Hour)) {
		t.Error("first_seen 应沿用旧值")
	}
}

func TestAcceptActions(t *testing.T) {
	now := time.Now().UTC()
	items := Scan(policy.Spec{}, baseInfo(), now)
	var ov policy.Overlay
	ov, err := Accept(ov, items[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(ov.DenyPorts) != 1 || ov.DenyPorts[0].Port != 8080 {
		t.Errorf("deny_port 未写入 overlay: %+v", ov)
	}
	if _, err := Accept(ov, items[0], nil); err == nil {
		t.Error("重复接受应报错")
	}

	manual := Item{Action: Action{Type: ActionManual}}
	if _, err := Accept(policy.Overlay{}, manual, nil); err != ErrManual {
		t.Errorf("manual 应返回 ErrManual，得到 %v", err)
	}

	iface := Item{Action: Action{Type: ActionAddIface, Iface: "br-9f8e"}}
	ov2, err := Accept(policy.Overlay{}, iface, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !ov2.EnableDocker || len(ov2.ExtraIfaces) != 1 {
		t.Errorf("加网桥应同时开启 docker 段: %+v", ov2)
	}
}

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := Path(dir)
	s := Store{Version: 1, GeneratedAt: time.Now().UTC(), Items: []Item{{ID: "a", Status: StatusOpen}}}
	if err := SaveStore(path, s); err != nil {
		t.Fatal(err)
	}
	got, err := LoadStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 1 || got.Items[0].ID != "a" {
		t.Errorf("往返失败: %+v", got)
	}
	if OpenCount(got) != 1 {
		t.Error("OpenCount 计算错误")
	}
}

func TestScanFindsStaleIface(t *testing.T) {
	now := time.Now().UTC()
	// 策略里写着 br-dead（docker 网络已删），主机上只剩 docker0/br-1a2b
	spec := policy.Spec{Docker: policy.DockerSpec{Enabled: true, Ifaces: []string{"docker0", "br-1a2b", "br-dead"}}}
	info := baseInfo() // 已含 docker0 / br-1a2b
	var got *Item
	items := Scan(spec, info, now)
	for i := range items {
		if items[i].Kind == KindStaleIface {
			got = &items[i]
		}
	}
	if got == nil {
		t.Fatalf("应提示 br-dead 失效: %+v", Scan(spec, info, now))
	}
	if got.Action.Type != ActionDropIface || got.Action.Iface != "br-dead" {
		t.Errorf("动作不对: %+v", got)
	}
	if _, err := Accept(policy.Overlay{}, *got, nil); err != nil {
		t.Errorf("drop_iface 应可接受: %v", err)
	}
}

func TestScanIgnoresNonDockerIfaceAndUnreachable(t *testing.T) {
	info := baseInfo()
	info.Reachable = false // docker 不可达时不判失效（避免整批误报）
	spec := policy.Spec{Docker: policy.DockerSpec{Enabled: true, Ifaces: []string{"br-dead"}}}
	for _, it := range Scan(spec, info, time.Now().UTC()) {
		if it.Kind == KindStaleIface {
			t.Errorf("docker 不可达时不应判失效: %+v", it)
		}
	}
	// 人手写的非 docker 设备名不能当成失效网桥
	info2 := baseInfo()
	spec2 := policy.Spec{Docker: policy.DockerSpec{Enabled: true, Ifaces: []string{"eth1", "bond0"}}}
	for _, it := range Scan(spec2, info2, time.Now().UTC()) {
		if it.Kind == KindStaleIface {
			t.Errorf("eth1/bond0 不应被判失效: %+v", it)
		}
	}
}

func TestViewIfaceAndApplyDrop(t *testing.T) {
	spec := policy.Spec{Docker: policy.DockerSpec{Enabled: true, Ifaces: []string{"docker0", "br-dead"}}}
	v := ViewIface(spec, baseInfo())
	if len(v.Stale) != 1 || v.Stale[0] != "br-dead" {
		t.Fatalf("stale 计算不对: %+v", v)
	}
	if IsDockerBridge("eth1") || !IsDockerBridge("br-1a2b") || !IsDockerBridge("docker0") {
		t.Error("IsDockerBridge 判定不对")
	}
	ov := policy.Overlay{DropIfaces: []string{"br-dead"}, ExtraIfaces: []string{"br-new"}}
	merged := policy.ApplyOverlay(spec, ov)
	for _, i := range merged.Docker.Ifaces {
		if i == "br-dead" {
			t.Errorf("drop_ifaces 未生效: %+v", merged.Docker.Ifaces)
		}
	}
	found := false
	for _, i := range merged.Docker.Ifaces {
		if i == "br-new" {
			found = true
		}
	}
	if !found {
		t.Errorf("extra_ifaces 未生效: %+v", merged.Docker.Ifaces)
	}
}

func TestCanDropRefusesLiveAndUnreachable(t *testing.T) {
	live := docker.Info{Reachable: true, Ifaces: []string{"docker0", "br-live"}}
	if err := CanDrop(live, "br-live"); err == nil {
		t.Error("网桥仍然存在时必须拒绝移除")
	}
	if err := CanDrop(live, "br-dead"); err != nil {
		t.Errorf("确实失效的网桥应允许移除: %v", err)
	}
	unreach := docker.Info{Reachable: false, Ifaces: []string{"docker0"}}
	if err := CanDrop(unreach, "br-dead"); err == nil {
		t.Error("docker 不可达时必须拒绝（无法复核）")
	}
}
