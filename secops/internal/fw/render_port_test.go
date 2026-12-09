package fw

import (
	"net/netip"
	"strings"
	"testing"
)

func TestRenderPortGuard(t *testing.T) {
	rs := Ruleset{
		Table:  "secops",
		Allow4: []netip.Prefix{pf("203.0.113.7/32")},
		PortAllows: []PortAllow{
			{Port: 22, Proto: "tcp", Prefix4: []netip.Prefix{pf("203.0.113.0/24")}, Note: "运维 SSH"},
			{Port: 5432, Proto: "tcp", Prefix6: []netip.Prefix{pf("2001:db8::/32")}},
		},
		PortDenies: []PortRule{{Port: 6379, Proto: "tcp", Note: "redis 绝不外露"}},
	}
	text, err := Render(rs)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"set ap_22_tcp4",
		"set ap_5432_tcp6",
		"chain ingress_port_guard",
		"hook input priority -300",
		"ip  saddr != @ap_22_tcp4 tcp dport 22 counter drop",
		"ip6 saddr != @ap_5432_tcp6 tcp dport 5432 counter drop",
		"tcp dport 6379 counter drop",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("缺少 %q\n%s", want, text)
		}
	}
	// 端口守卫必须早于白名单链，否则全局白名单可以绕过端口限制
	if strings.Index(text, "chain ingress_port_guard") > strings.Index(text, "chain ingress_allow") {
		t.Error("端口守卫链应排在 ingress_allow 之前")
	}
	// 缺 established 放行会把正在使用的 SSH 连接切断
	guardStart := strings.Index(text, "chain ingress_port_guard")
	guardBody := text[guardStart:strings.Index(text, "chain ingress_allow")]
	if !strings.Contains(guardBody, "ct state established,related accept") {
		t.Error("端口守卫链内缺少 established 放行，apply 会切断已建立连接")
	}
	// 只有 v6 集合，不应生成 v4 规则
	if strings.Contains(text, "ip  saddr != @ap_5432_tcp6") {
		t.Error("v6-only 端口白名单不应生成 ip 规则")
	}
}

func TestRenderPortGuardOmittedWhenEmpty(t *testing.T) {
	text, err := Render(Ruleset{Table: "secops"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "ingress_port_guard") {
		t.Error("未声明端口规则时不应生成端口守卫链（少一条链少一次性能开销）")
	}
}

func TestRenderPortValidate(t *testing.T) {
	cases := []struct {
		name string
		rs   Ruleset
		want string
	}{
		{"端口越界", Ruleset{Table: "s", PortDenies: []PortRule{{Port: 70000, Proto: "tcp"}}}, "越界"},
		{"协议非法", Ruleset{Table: "s", PortDenies: []PortRule{{Port: 80, Proto: "icmp"}}}, "tcp|udp"},
		{"白名单为空", Ruleset{Table: "s", PortAllows: []PortAllow{{Port: 22, Proto: "tcp"}}}, "白名单为空"},
		{"端口冲突", Ruleset{Table: "s",
			PortAllows: []PortAllow{{Port: 80, Proto: "tcp", Prefix4: []netip.Prefix{pf("10.0.0.0/8")}}},
			PortDenies: []PortRule{{Port: 80, Proto: "tcp"}}}, "语义矛盾"},
	}
	for _, c := range cases {
		if _, err := Render(c.rs); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: 期望错误含 %q，实际 %v", c.name, c.want, err)
		}
	}
}

func TestRenderDockerForward(t *testing.T) {
	rs := Ruleset{
		Table:     "secops",
		Allow4:    []netip.Prefix{pf("203.0.113.0/24")},
		Intel4:    []netip.Prefix{pf("45.0.0.1/32")},
		AllowOnly: true,
		Docker:    &DockerRules{Ifaces: []string{"docker0", "br-1a2b3c"}, AllowOnly: true, EgressDeny: true},
	}
	text, err := Render(rs)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"chain fwd_in",
		"chain fwd_out",
		"hook forward priority -10",
		`oifname { "docker0", "br-1a2b3c" } ip  saddr @intel4  counter drop`,
		`oifname { "docker0", "br-1a2b3c" } ip  saddr != @allow4 counter drop`,
		`iifname { "docker0", "br-1a2b3c" } ip  daddr @manual4 counter drop`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("缺少 %q\n%s", want, text)
		}
	}
	// 出向绝不能做白名单，否则容器断网
	outStart := strings.Index(text, "chain fwd_out")
	if strings.Contains(text[outStart:], "! @allow4") {
		t.Error("fwd_out 里出现白名单丢弃：容器出网会被切断")
	}
	// priority -10 必须早于 Docker 的 0，且不能用同优先级
	if strings.Contains(text, "hook forward priority 0") {
		t.Error("forward 链不得使用 priority 0（与 Docker 顺序不可控）")
	}
}

func TestRenderDockerNoEgress(t *testing.T) {
	rs := Ruleset{Table: "secops", Docker: &DockerRules{Ifaces: []string{"docker0"}, EgressDeny: false}}
	text, err := Render(rs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "chain fwd_in") {
		t.Error("应生成入向链")
	}
	if strings.Contains(text, "chain fwd_out") {
		t.Error("egress_deny=false 时不应生成出向链")
	}
}

func TestRenderDockerValidate(t *testing.T) {
	if _, err := Render(Ruleset{Table: "s", Docker: &DockerRules{}}); err == nil {
		t.Error("ifaces 为空应报错并提示用 secops env 查看")
	}
	if _, err := Render(Ruleset{Table: "s", Docker: &DockerRules{Ifaces: []string{"bad iface"}}}); err == nil {
		t.Error("非法网桥名应报错")
	}
}
