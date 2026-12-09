package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"secops/internal/docker"
)

func TestCompilePortAllowFallbackToGlobal(t *testing.T) {
	c, err := Compile(Spec{
		Allow:      []string{"203.0.113.7/32", "2001:db8::1/128"},
		AllowPorts: []PortAllowSpec{{Port: 22}},
	}, "secops")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RS.PortAllows) != 1 {
		t.Fatalf("期望 1 条端口白名单，得到 %d", len(c.RS.PortAllows))
	}
	pa := c.RS.PortAllows[0]
	if pa.Proto != "tcp" {
		t.Errorf("proto 省略时应按 tcp，得到 %q", pa.Proto)
	}
	if len(pa.Prefix4) != 1 || len(pa.Prefix6) != 1 {
		t.Errorf("应继承全局 allow 的双栈地址：%+v", pa)
	}
	if len(c.Warnings) == 0 || !strings.Contains(strings.Join(c.Warnings, "|"), "回退") {
		t.Errorf("回退全局 allow 时应给出警告，实际 %v", c.Warnings)
	}
}

func TestCompilePortAllowRequiresSources(t *testing.T) {
	if _, err := Compile(Spec{AllowPorts: []PortAllowSpec{{Port: 22}}}, "secops"); err == nil {
		t.Fatal("无 cidrs 且无全局 allow 时必须拒绝（否则等于关端口却无人知情）")
	}
}

func TestCompilePortAllowConflictBlocking(t *testing.T) {
	c, err := Compile(Spec{
		Allow:      []string{"10.0.0.0/24"},
		ManualDeny: []string{"10.0.0.0/8"},
		AllowPorts: []PortAllowSpec{{Port: 22, CIDRs: []string{"10.0.0.5/32"}}},
	}, "secops")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Blocking() {
		t.Error("端口白名单被黑名单覆盖也必须阻断应用")
	}
}

func TestCompilePortDenyAndProto(t *testing.T) {
	c, err := Compile(Spec{
		DenyPorts: []PortDenySpec{{Port: 6379}, {Port: 161, Proto: "UDP"}},
	}, "secops")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RS.PortDenies) != 2 {
		t.Fatalf("期望 2 条端口封禁，得到 %d", len(c.RS.PortDenies))
	}
	if c.RS.PortDenies[1].Proto != "udp" {
		t.Errorf("协议名应归一为小写 udp，得到 %q", c.RS.PortDenies[1].Proto)
	}
	if _, err := Compile(Spec{DenyPorts: []PortDenySpec{{Port: 80, Proto: "icmp"}}}, "secops"); err == nil {
		t.Error("非法协议必须拒绝")
	}
}

func TestCompileDockerAutoDiscoverIfaces(t *testing.T) {
	// 显式 ifaces：最稳，不依赖本机是否真有 docker0
	c, err := Compile(Spec{
		Allow:  []string{"10.0.0.0/24"},
		Docker: DockerSpec{Enabled: true, Ifaces: []string{"docker0"}},
	}, "secops")
	if err != nil {
		t.Fatal(err)
	}
	if c.RS.Docker == nil || len(c.RS.Docker.Ifaces) != 1 {
		t.Fatalf("docker 段未落地: %+v", c.RS.Docker)
	}
	if !c.RS.Docker.EgressDeny {
		t.Error("egress_deny 未声明时应默认开启")
	}
	if len(c.Warnings) == 0 || !strings.Contains(strings.Join(c.Warnings, "|"), "egress_deny") {
		t.Errorf("默认行为应告知用户，实际 %v", c.Warnings)
	}
}

func TestCompileDockerEgressExplicitOff(t *testing.T) {
	off := false
	c, err := Compile(Spec{Docker: DockerSpec{Enabled: true, Ifaces: []string{"br-x"}, EgressDeny: &off}}, "secops")
	if err != nil {
		t.Fatal(err)
	}
	if c.RS.Docker.EgressDeny {
		t.Error("显式 egress_deny=false 应生效")
	}
}

func TestCompileDockerEnableWithoutAnyIface(t *testing.T) {
	// 本机无容器网桥（CI/裸机）时必须报错，而不是静默渲染一条匹配不到任何接口的链
	if got := docker.DiscoverIfaces("/nonexistent-sys-class-net"); len(got) != 0 {
		t.Skip("测试机意外存在容器网桥，跳过")
	}
	_, err := Compile(Spec{Docker: DockerSpec{Enabled: true}}, "secops")
	if err == nil {
		t.Skip("测试机 /sys/class/net 存在容器网桥，自动发现成功，无法覆盖该分支")
	}
	if !strings.Contains(err.Error(), "secops env") {
		t.Errorf("报错应指引用户用 secops env 查网桥名，实际: %v", err)
	}
}

func TestLoadSamplePolicyWithDockerAndPorts(t *testing.T) {
	// 端到端：样例文件必须能被 Load+Compile 跑通，防止文档与代码漂移
	data := `{
  "allow": ["203.0.113.7/32"],
  "manual_deny": ["45.0.0.1/32"],
  "allow_ports": [
    {"port": 22, "proto": "tcp", "note": "运维 SSH"},
    {"port": 5432, "cidrs": ["10.8.0.0/24"], "note": "只给应用网段"}
  ],
  "deny_ports": [{"port": 6379, "note": "redis 绝不外露"}],
  "allow_only": false,
  "docker": {"enabled": true, "ifaces": ["docker0"], "egress_deny": true}
}`
	p := filepath.Join(t.TempDir(), "fw.json")
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	spec, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Compile(spec, "secops")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RS.PortAllows) != 2 || len(c.RS.PortDenies) != 1 || c.RS.Docker == nil {
		t.Fatalf("样例策略未完整编译: %+v", c.RS.Counts())
	}
}
