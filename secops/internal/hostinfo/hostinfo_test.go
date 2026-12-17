package hostinfo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const tcp4Sample = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0016 0100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 1
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2
   2: 0100007F:0016 0500000A:C001 01 00000000:00000000 00:00000000 00000000     0        0 3
   3: 0100007F:1F90 0500000A:C002 01 00000000:00000000 00:00000000 00000000     0        0 4
`

const tcp6Sample = `  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:0016 00000000000000000000000001000000:9C40 01
`

func TestPeersFromProc(t *testing.T) {
	got := PeersFromProc(tcp4Sample, tcp6Sample, "")
	// 期望：127.0.0.1（本地自连）、10.0.0.5（:22 established）；6379 那条不是 22 端口应排除；LISTEN 排除
	var ips []string
	for _, p := range got {
		ips = append(ips, p.IP)
	}
	joined := strings.Join(ips, ",")
	if !strings.Contains(joined, "10.0.0.5") {
		t.Errorf("应识别出 10.0.0.5，实际 %v", ips)
	}
	if strings.Contains(joined, "127.0.0.1:") {
		t.Errorf("不应带端口: %v", ips)
	}
	if len(got) == 0 {
		t.Fatal("不应为空")
	}
	for _, p := range got {
		if p.Count < 1 {
			t.Errorf("计数应 >=1: %+v", p)
		}
	}
}

func TestPeersFromProcPorts(t *testing.T) {
	// 2020（0x07E4）上有一条来自 10.0.0.5 的 ESTABLISHED 连接；22 端口上没有。
	const sample2020 = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:07E4 0500000A:C001 01 00000000:00000000 00:00000000 00000000     0        0 1
`
	got := PeersFromProcPorts(sample2020, "", "", []int{2020})
	if len(got) != 1 || got[0].IP != "10.0.0.5" {
		t.Fatalf("2020 端口应识别出 10.0.0.5，实际 %+v", got)
	}
	// 默认（只认 22）在 2020 样本上应为空
	if got := PeersFromProc(sample2020, "", ""); len(got) != 0 {
		t.Errorf("默认端口 22 不应匹配 2020 连接，实际 %+v", got)
	}
	// 多端口集合：22 与 2020 都要认
	gotMulti := PeersFromProcPorts(sample2020, "", "", []int{22, 2020})
	if len(gotMulti) != 1 || gotMulti[0].IP != "10.0.0.5" {
		t.Errorf("多端口集合应识别 10.0.0.5，实际 %+v", gotMulti)
	}
}

func TestHexIP(t *testing.T) {
	cases := map[string]string{
		"0100007F:0016": "127.0.0.1",
		"0500000A:1F90": "10.0.0.5",
		"0101A8C0:0016": "192.168.1.1",
	}
	for in, want := range cases {
		if got := hexIP(in); got != want {
			t.Errorf("hexIP(%q)=%q want %q", in, got, want)
		}
	}
	if hexIP("zz:1") != "" {
		t.Error("非法十六进制应返回空")
	}
}

func TestVendor(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sys/class/dmi/id"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sys/class/dmi/id/sys_vendor"), []byte("Alibaba Cloud\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := Vendor(root); got != "aliyun" {
		t.Errorf("got %q want aliyun", got)
	}
	if hint := ConsoleHint("aws"); !strings.Contains(hint, "Session Manager") {
		t.Error("AWS 提示应给出 SSM 这条免放行通道")
	}
}

func TestBuildSuggestions(t *testing.T) {
	s := BuildSuggestions(nil, "aliyun", []Peer{{IP: "100.64.1.9", Count: 1}})
	if len(s.Warnings) < 2 {
		t.Errorf("应同时提示 rescue 为空与 CGNAT 风险，实际 %v", s.Warnings)
	}
	if len(s.SSHPeers) != 1 || s.SSHPeers[0] != "100.64.1.9" {
		t.Errorf("ssh peers 未带上: %+v", s)
	}
	if !strings.Contains(s.ConsoleHint, "VNC") {
		t.Error("控制台提示缺失")
	}
}
