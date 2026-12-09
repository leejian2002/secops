package policy

import (
	"strings"
	"testing"

	"secops/internal/config"
	"secops/internal/netutil"
)

func TestCompileBlockingConflict(t *testing.T) {
	c, err := Compile(Spec{
		Allow:      []string{"10.1.2.3/32"},
		ManualDeny: []string{"10.0.0.0/8"},
	}, "secops")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Blocking() {
		t.Fatal("黑名单盖住白名单必须被判为阻断级")
	}
	if len(c.DenyCoversAllow) != 1 {
		t.Fatalf("期望 1 条阻断冲突，得到 %d", len(c.DenyCoversAllow))
	}
}

func TestCompileAllowOnlyRequiresAllow(t *testing.T) {
	if _, err := Compile(Spec{AllowOnly: true}, "secops"); err == nil {
		t.Fatal("allow_only 无白名单时必须拒绝")
	} else if !strings.Contains(err.Error(), "allow") {
		t.Fatalf("错误信息应说明 allow 为空: %v", err)
	}
}

func TestCompileGeoAllowOnlyMergesIntoAllow(t *testing.T) {
	c, err := Compile(Spec{
		Geo:     []string{"1.0.0.0/8", "203.0.113.0/24"},
		GeoMode: "allow-only",
	}, "secops")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RS.Geo4) != 0 {
		t.Fatalf("allow-only 模式下 geo 不应保留为封禁集合: %v", c.RS.Geo4)
	}
	if len(c.RS.Allow4) != 2 {
		t.Fatalf("geo 条目应并入 allow，实际 allow4=%v", c.RS.Allow4)
	}
}

func TestCompileDedupAndAggregate(t *testing.T) {
	c, err := Compile(Spec{
		Allow: []string{"203.0.113.1/32", "203.0.113.1/32", "10.0.0.0/25", "10.0.0.128/25"},
	}, "secops")
	if err != nil {
		t.Fatal(err)
	}
	// 4 条应合并为 2 条：203.0.113.1/32 与 10.0.0.0/24
	if got := c.RS.Counts()["allow4"]; got != 2 {
		t.Fatalf("聚合后期望 2 条，得到 %d: %v", got, c.RS.Allow4)
	}
}

func TestCompileAllowsNonBlockingOverlap(t *testing.T) {
	// 白名单盖住黑名单：只记账，不阻断
	c, err := Compile(Spec{
		Allow:      []string{"10.0.0.0/8"},
		ManualDeny: []string{"10.9.9.9/32"},
	}, "secops")
	if err != nil {
		t.Fatal(err)
	}
	if c.Blocking() {
		t.Fatal("allow_covers_deny 不应阻断应用")
	}
	if len(c.AllowCoversDeny) != 1 {
		t.Fatalf("应记录 1 条被抑制的黑名单，得到 %d", len(c.AllowCoversDeny))
	}
}

func TestApplyRefusesBlockingConflictWithoutTouchingSystem(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Rebase(dir)
	p := cfg.Paths()
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	c, err := Compile(Spec{Allow: []string{"10.1.2.3/32"}, ManualDeny: []string{"10.0.0.0/8"}}, "secops")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(cfg, p, c, "test", "unit", true, nil); err == nil {
		t.Fatal("阻断级冲突必须拒绝应用")
	} else if !strings.Contains(err.Error(), "冲突") {
		t.Fatalf("错误信息应说明冲突: %v", err)
	}
}

func TestCompileParseErrorIsLoud(t *testing.T) {
	if _, err := Compile(Spec{Allow: []string{"not-an-ip"}}, "secops"); err == nil {
		t.Fatal("非法地址必须报错，不能静默忽略")
	}
	_ = netutil.Aggregate(nil)
}
