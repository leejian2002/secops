package netutil

import (
	"math/big"
	"net/netip"
	"testing"
)

func mustCIDR(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("解析 %q 失败: %v", s, err)
	}
	return p
}

func TestParseVariants(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"1.2.3.4", "1.2.3.4/32"},
		{"1.2.3.4/24", "1.2.3.0/24"},
		{"1.2.3.4:22", "1.2.3.4/32"},
		{"[2001:db8::1]:443", "2001:db8::1/128"},
		{"2001:db8::/32", "2001:db8::/32"},
	}
	for _, c := range cases {
		p, err := Parse(c.in)
		if err != nil {
			t.Fatalf("Parse(%q) 报错: %v", c.in, err)
		}
		if p.String() != c.want {
			t.Errorf("Parse(%q)=%s，期望 %s", c.in, p.String(), c.want)
		}
	}
	for _, bad := range []string{"", "abc", "1.2.3.4/33", "1.2.3.256"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) 应当报错", bad)
		}
	}
}

func TestAggregate(t *testing.T) {
	got := Aggregate([]netip.Prefix{
		mustCIDR(t, "10.0.0.128/25"),
		mustCIDR(t, "10.0.0.0/25"),
		mustCIDR(t, "10.1.0.0/16"),
		mustCIDR(t, "10.0.0.0/8"),
	})
	if len(got) != 1 || got[0].String() != "10.0.0.0/8" {
		t.Fatalf("聚合结果=%v，期望只有 10.0.0.0/8", got)
	}
	// 不相邻的不应合并
	got = Aggregate([]netip.Prefix{mustCIDR(t, "192.168.0.0/24"), mustCIDR(t, "192.168.2.0/24")})
	if len(got) != 2 {
		t.Fatalf("不相邻前缀被错误合并: %v", got)
	}
}

func TestRangeToPrefixesIPv4(t *testing.T) {
	first, _ := netip.ParseAddr("1.2.3.4")
	last, _ := netip.ParseAddr("1.2.5.9")
	ps, err := RangeToPrefixes(first, last)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) == 0 {
		t.Fatal("空结果")
	}
	// 覆盖等效性：地址总数必须等于区间大小，且每个前缀都落在区间内
	total := new(big.Int)
	for _, p := range ps {
		lo := p.Masked().Addr()
		hi := lastAddr(p)
		if cmpAddr(lo, first) < 0 || cmpAddr(hi, last) > 0 {
			t.Fatalf("前缀 %s 越界（区间 %s - %s）", p, first, last)
		}
		size := new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits()))
		total.Add(total, size)
	}
	want := new(big.Int).Sub(new(big.Int).SetBytes(u32Bytes(last)), new(big.Int).SetBytes(u32Bytes(first)))
	want.Add(want, big.NewInt(1))
	if total.Cmp(want) != 0 {
		t.Fatalf("覆盖地址数=%s，期望 %s（前缀 %v）", total, want, ps)
	}
}

func u32Bytes(a netip.Addr) []byte {
	v := addrToU32(a)
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

func lastAddr(p netip.Prefix) netip.Addr {
	v := addrToU32(p.Masked().Addr())
	size := uint32(1) << uint(32-p.Bits())
	if p.Bits() == 0 {
		return netip.AddrFrom4([4]byte{255, 255, 255, 255})
	}
	v += size - 1
	return u32ToAddr(v)
}

func cmpAddr(a, b netip.Addr) int {
	if a.Compare(b) < 0 {
		return -1
	}
	if a.Compare(b) > 0 {
		return 1
	}
	return 0
}

func TestRangeToPrefixesIPv6(t *testing.T) {
	first, _ := netip.ParseAddr("2001:db8::1")
	last, _ := netip.ParseAddr("2001:db8::ffff")
	ps, err := RangeToPrefixes(first, last)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) == 0 {
		t.Fatal("空结果")
	}
	for _, p := range ps {
		if !p.Addr().Is6() {
			t.Fatalf("混入 IPv4 前缀 %s", p)
		}
		if !Contains(mustCIDR(t, "2001:db8::/32"), p) {
			t.Fatalf("前缀 %s 超出 2001:db8::/32", p)
		}
	}
}

func TestCheckConflicts(t *testing.T) {
	allow := Aggregate([]netip.Prefix{mustCIDR(t, "10.0.0.0/8"), mustCIDR(t, "203.0.113.5/32")})
	deny := Aggregate([]netip.Prefix{mustCIDR(t, "10.1.2.3/32"), mustCIDR(t, "198.51.100.0/24")})

	acd, dca := CheckConflicts(allow, deny)
	if len(acd) != 1 {
		t.Fatalf("allow_covers_deny 期望 1 条，得到 %d: %v", len(acd), acd)
	}
	if len(dca) != 0 {
		t.Fatalf("deny_covers_allow 期望 0 条，得到 %d: %v", len(dca), dca)
	}

	// 反向：黑名单盖住白名单 → 必须被判为阻断级
	_, dca = CheckConflicts(Aggregate([]netip.Prefix{mustCIDR(t, "10.1.2.3/32")}),
		Aggregate([]netip.Prefix{mustCIDR(t, "10.0.0.0/8")}))
	if len(dca) != 1 {
		t.Fatalf("deny_covers_allow 期望 1 条，得到 %d", len(dca))
	}
	if dca[0].Kind != "deny_covers_allow" {
		t.Fatalf("冲突类型错误: %s", dca[0].Kind)
	}
}

func TestElements(t *testing.T) {
	got := Elements([]netip.Prefix{mustCIDR(t, "1.0.0.0/8"), mustCIDR(t, "2001:db8::/32")})
	want := "1.0.0.0/8,\n    2001:db8::/32"
	if got != want {
		t.Fatalf("Elements=%q，期望 %q", got, want)
	}
}
