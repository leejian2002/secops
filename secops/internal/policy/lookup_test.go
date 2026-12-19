package policy

import (
	"net/netip"
	"testing"
)

func TestMatchIP(t *testing.T) {
	idx := GeoIndex{
		Countries: map[string][]netip.Prefix{
			"cn": {mustPrefix(t, "1.0.0.0/8"), mustPrefix(t, "2.0.0.0/8")},
		},
		ASNs: map[int][]netip.Prefix{
			64512: {mustPrefix(t, "3.0.0.0/8")},
		},
	}
	spec := Spec{
		Allow:      []string{"10.0.0.0/8"},
		ManualDeny: []string{"192.168.0.0/16"},
		AllowEntries: []SourceEntry{
			{CIDRs: []string{"172.16.0.0/12"}},
			{Countries: []string{"cn"}},
		},
		DenyEntries: []SourceEntry{
			{ASNs: []int{64512}},
		},
	}

	cases := []struct {
		name      string
		ip        string
		wantAllow int
		wantDeny  int
		matched   bool
	}{
		{"命中旧白名单", "10.1.2.3", 1, 0, true},
		{"命中旧禁止", "192.168.1.1", 0, 1, true},
		{"命中白名单条目CIDR", "172.16.5.5", 1, 0, true},
		{"命中白名单国家展开", "1.2.3.4", 1, 0, true},
		{"命中白名单国家展开2", "2.9.9.9", 1, 0, true},
		{"命中禁止ASN展开", "3.4.5.6", 0, 1, true},
		{"不命中任何规则", "8.8.8.8", 0, 0, false},
		{"IPv6命中", "fd00::1", 0, 0, false},
	}
	for _, tc := range cases {
		got, err := MatchIP(spec, idx, tc.ip)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(got.InAllow) != tc.wantAllow {
			t.Errorf("%s: in_allow=%d want %d (%+v)", tc.name, len(got.InAllow), tc.wantAllow, got.InAllow)
		}
		if len(got.InDeny) != tc.wantDeny {
			t.Errorf("%s: in_deny=%d want %d (%+v)", tc.name, len(got.InDeny), tc.wantDeny, got.InDeny)
		}
		if got.Matched != tc.matched {
			t.Errorf("%s: matched=%v want %v", tc.name, got.Matched, tc.matched)
		}
	}

	// 非法 IP 应报错
	if _, err := MatchIP(spec, idx, "not-an-ip"); err == nil {
		t.Error("非法 IP 应返回错误")
	}
}

func TestMatchIPMissingGeoSkipsEntry(t *testing.T) {
	// 条目引用了不存在的国家集合，应跳过该条目而非整体报错
	idx := GeoIndex{Countries: map[string][]netip.Prefix{}}
	spec := Spec{AllowEntries: []SourceEntry{{Countries: []string{"zz"}}}}
	got, err := MatchIP(spec, idx, "1.1.1.1")
	if err != nil {
		t.Fatalf("缺失地理集合不应报错: %v", err)
	}
	if got.Matched {
		t.Error("缺失集合的条目应被跳过，不应命中")
	}
}

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("bad prefix %s: %v", s, err)
	}
	return p
}
