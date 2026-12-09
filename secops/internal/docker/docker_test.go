package docker

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParsePortMap(t *testing.T) {
	cases := []struct {
		spec string
		n    int
		pub  int
	}{
		{"0.0.0.0:8080->80/tcp, 0.0.0.0:8443->443/tcp, [::]:8080->80/tcp", 3, 3},
		{"127.0.0.1:9090->90/tcp", 1, 0},
		{"127.0.0.1:5432->5432/tcp, [::]:5432->5432/tcp", 2, 1},
		{"8080->80/tcp", 1, 1}, // 无宿主地址等价 0.0.0.0
		{"", 0, 0},
		{"80/tcp", 0, 0}, // 未发布端口
		{"0.0.0.0:8000-8002->8000-8002/tcp", 3, 3},
	}
	for _, c := range cases {
		got := ParsePortMap("web", c.spec)
		if len(got) != c.n {
			t.Errorf("%q 期望 %d 条，得到 %d: %+v", c.spec, c.n, len(got), got)
			continue
		}
		pub := 0
		for _, p := range got {
			if p.Public {
				pub++
			}
		}
		if pub != c.pub {
			t.Errorf("%q 期望 %d 条对外，得到 %d", c.spec, c.pub, pub)
		}
	}
}

func TestParsePortMapFields(t *testing.T) {
	got := ParsePortMap("blog", "0.0.0.0:8080->80/tcp")
	if len(got) != 1 {
		t.Fatalf("应解析出 1 条，得到 %+v", got)
	}
	p := got[0]
	if p.Container != "blog" || p.HostIP != "0.0.0.0" || p.HostPort != 8080 || p.InnerPort != 80 || p.Proto != "tcp" {
		t.Errorf("字段解析错误：%+v", p)
	}
}

func TestDiscoverIfaces(t *testing.T) {
	root := t.TempDir()
	// 真实容器网桥：目录下有 bridge 子目录
	for _, n := range []string{"docker0", "br-1a2b"} {
		if err := os.MkdirAll(filepath.Join(root, n, "bridge"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// 干扰项：br- 前缀但非网桥、普通网卡
	if err := os.MkdirAll(filepath.Join(root, "br-notbridge"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "eth0"), 0o755); err != nil {
		t.Fatal(err)
	}
	got := DiscoverIfaces(root)
	if len(got) != 2 || got[0] != "br-1a2b" || got[1] != "docker0" {
		t.Errorf("期望 [br-1a2b docker0]，得到 %v", got)
	}
	if DiscoverIfaces(filepath.Join(root, "nope")) != nil {
		t.Error("目录不存在时应返回 nil 而不是报错")
	}
}
