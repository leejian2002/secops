package policy

import (
	"strings"
	"testing"

	"secops/internal/netutil"
)

func idxWith(t *testing.T, countries map[string]string, asns map[int]string) GeoIndex {
	t.Helper()
	idx := NewGeoIndex()
	for k, raw := range countries {
		ps, err := netutil.ParseList(strings.Split(raw, ","))
		if err != nil {
			t.Fatal(err)
		}
		idx.Countries[k] = ps
	}
	for n, raw := range asns {
		ps, err := netutil.ParseList(strings.Split(raw, ","))
		if err != nil {
			t.Fatal(err)
		}
		idx.ASNs[n] = ps
	}
	return idx
}

func TestCompileDenyEntryCountry(t *testing.T) {
	idx := idxWith(t, map[string]string{"cn": "1.0.4.0/24,1.0.8.0/24"}, nil)
	c, err := CompileWithGeo(Spec{
		DenyEntries: []SourceEntry{{Countries: []string{"CN"}, Note: "按国家封禁"}},
	}, "secops", idx)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RS.Geo4) != 2 {
		t.Fatalf("按国家封禁应展开成 2 条 geo4，实际 %v", c.RS.Geo4)
	}
	if c.RS.Counts()["geo4"] != 2 {
		t.Fatalf("counts.geo4 应为 2：%v", c.RS.Counts())
	}
}

func TestCompileAllowEntryASN(t *testing.T) {
	idx := idxWith(t, nil, map[int]string{4134: "203.0.113.0/24"})
	c, err := CompileWithGeo(Spec{
		AllowEntries: []SourceEntry{{ASNs: []int{4134}}},
		DenyEntries:  []SourceEntry{{CIDRs: []string{"203.0.113.0/24"}}},
	}, "secops", idx)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RS.AllowASN4) != 1 {
		t.Fatalf("按 ASN 的白名单应进 allow_asn4，实际 %v", c.RS.AllowASN4)
	}
	// 白名单与黑名单重叠时不阻断应用，但必须解释谁赢
	if c.Blocking() {
		t.Fatal("条目级白名单覆盖黑名单不应阻断应用（accept 先于 drop）")
	}
	found := false
	for _, w := range c.Warnings {
		if strings.Contains(w, "白名单优先") {
			found = true
		}
	}
	if !found {
		t.Fatalf("应给出白名单优先的解释：%v", c.Warnings)
	}
}

func TestCompileEntryMissingLibrary(t *testing.T) {
	idx := NewGeoIndex()
	_, err := CompileWithGeo(Spec{DenyEntries: []SourceEntry{{Countries: []string{"RU"}}}}, "secops", idx)
	if err == nil || !strings.Contains(err.Error(), "没有该国家") {
		t.Fatalf("缺国家集合应明确报错，实际 %v", err)
	}
	_, err = CompileWithGeo(Spec{AllowEntries: []SourceEntry{{ASNs: []int{4134}}}}, "secops", idx)
	if err == nil || !strings.Contains(err.Error(), "ASN 4134") {
		t.Fatalf("缺 ASN 集合应明确报错，实际 %v", err)
	}
}

func TestCompileEntryEmptyRejected(t *testing.T) {
	if _, err := CompileWithGeo(Spec{DenyEntries: []SourceEntry{{}}}, "secops", NewGeoIndex()); err == nil {
		t.Fatal("空条目应报错（否则会静默不封）")
	}
}

func TestCompileAllowOnlyWithEntries(t *testing.T) {
	idx := idxWith(t, nil, map[int]string{4134: "203.0.113.0/24"})
	if _, err := CompileWithGeo(Spec{AllowOnly: true, AllowEntries: []SourceEntry{{ASNs: []int{4134}}}}, "secops", idx); err != nil {
		t.Fatalf("allow_only 下仅靠条目白名单也应允许：%v", err)
	}
}
