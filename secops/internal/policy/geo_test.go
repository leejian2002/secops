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

func TestLegacyIgnoredWhenEntriesPresent(t *testing.T) {
	// 同一份数据不能两条路径都生效：有 allow_entries 时旧 allow 必须被忽略。
	c, err := CompileWithGeo(Spec{
		Allow:        []string{"10.9.9.9/32"},
		AllowEntries: []SourceEntry{{CIDRs: []string{"10.1.1.1/32"}}},
	}, "secops", NewGeoIndex())
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RS.Allow4) != 0 {
		t.Fatalf("旧 allow 应被忽略，实际 allow4=%v", c.RS.Allow4)
	}
	if len(c.RS.AllowGeo4) != 1 || c.RS.AllowGeo4[0].String() != "10.1.1.1/32" {
		t.Fatalf("应只按条目生成 allow_geo4，实际 %v", c.RS.AllowGeo4)
	}
	found := false
	for _, w := range c.Warnings {
		if strings.Contains(w, "已忽略旧 allow") {
			found = true
		}
	}
	if !found {
		t.Fatalf("应提示旧 allow 被忽略：%v", c.Warnings)
	}
}

func TestPortAllowFallsBackToEntries(t *testing.T) {
	// 迁移后旧 allow 清空，端口白名单的“回退全局白名单”仍要能拿到条目里的 CIDR。
	c, err := CompileWithGeo(Spec{
		AllowEntries: []SourceEntry{{CIDRs: []string{"203.0.113.7/32"}}},
		AllowPorts:   []PortAllowSpec{{Port: 22, Proto: "tcp"}},
	}, "secops", NewGeoIndex())
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RS.PortAllows) != 1 || len(c.RS.PortAllows[0].Prefix4) != 1 {
		t.Fatalf("端口白名单应回退到条目 CIDR：%+v", c.RS.PortAllows)
	}
}

func TestCompileAllowOnlyWithEntries(t *testing.T) {
	idx := idxWith(t, nil, map[int]string{4134: "203.0.113.0/24"})
	if _, err := CompileWithGeo(Spec{AllowOnly: true, AllowEntries: []SourceEntry{{ASNs: []int{4134}}}}, "secops", idx); err != nil {
		t.Fatalf("allow_only 下仅靠条目白名单也应允许：%v", err)
	}
}
