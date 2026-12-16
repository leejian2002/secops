package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"secops/internal/config"
	"secops/internal/geo"
	"secops/internal/policy"
	"secops/internal/store"
)

// writeGeoLibrary 在测试服务器里装一份最小可用的库（列格式与生产一致）。
func writeGeoLibrary(t *testing.T, s *Server, kind, rows string) string {
	t.Helper()
	path := config.GeoLibraryFile(s.Paths.StateDir, kind)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	header := "first_ip,last_ip,continent_code,continent_name,country_code,country_name,state_prov,city_name,lat,lon\n"
	if kind == geo.KindASN {
		header = "first_ip,last_ip,asn,as_name\n"
	}
	if err := os.WriteFile(path, []byte(header+rows), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := geo.SaveMeta(filepath.Dir(path), geo.Meta{Kind: kind, BuildDate: "20261212", Blocks: 1}); err != nil {
		t.Fatal(err)
	}
	return path
}

func writePolicyFile(t *testing.T, s *Server, doc map[string]any) {
	t.Helper()
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policy.BasePolicyPath(s.Paths.PolicyDir), append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func seedGeoState(t *testing.T, s *Server, geoMap map[string][]string) {
	t.Helper()
	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	for k, entries := range geoMap {
		st.Geo[k] = store.GeoState{Key: k, Mode: "deny-only", Source: "test", BuiltAt: time.Now().UTC(), Entries: entries}
	}
	if err := st.Save(s.Paths.StatePath); err != nil {
		t.Fatal(err)
	}
}

func TestGeoCollectionsViewListsCountsAndRefs(t *testing.T) {
	s := newSettingsTestServer(t)
	writeGeoLibrary(t, s, geo.KindCountry,
		"1.0.0.0,1.0.0.255,AS,Asia,CN,China,Beijing,Beijing,39.9,116.4\n"+
			"8.8.8.0,8.8.8.255,NA,North America,US,United States,California,Mountain View,37.4,-122.1\n"+
			"2.0.0.0,2.0.0.255,AS,Asia,JP,Japan,Tokyo,Tokyo,35.6,139.6\n")
	writeGeoLibrary(t, s, geo.KindASN,
		"203.0.113.0,203.0.113.255,4134,CHINANET-BACKBONE\n"+
			"198.51.100.0,198.51.100.255,13335,CLOUDFLARENET\n")
	seedGeoState(t, s, map[string][]string{
		"cn":       {"1.0.0.0/24", "8.8.8.0/24"},
		"asn:4134": {"203.0.113.0/24"},
	})
	writePolicyFile(t, s, map[string]any{
		"table":         s.Cfg.Firewall.Table,
		"allow_entries": []any{map[string]any{"countries": []string{"CN"}, "note": "允许中国"}},
		"deny_entries":  []any{map[string]any{"asns": []int{4134}}},
	})

	v := s.geoCollectionsView("")
	if len(v.Collections) != 2 {
		t.Fatalf("应有 2 个集合，实际 %+v", v.Collections)
	}
	byKey := map[string]geoCollectionItem{}
	for _, c := range v.Collections {
		byKey[c.Key] = c
	}
	cn, ok := byKey["cn"]
	if !ok || cn.Label != "CN" || cn.Name != "China" || cn.Entries != 2 || !cn.HasLib || !cn.Rebuild {
		t.Fatalf("cn 集合信息不完整: %+v", cn)
	}
	if len(cn.Refs) != 1 || cn.Refs[0].List != "allow_entries" || cn.Refs[0].Index != 1 {
		t.Fatalf("cn 应被 allow_entries 第 1 条引用: %+v", cn.Refs)
	}
	asn, ok := byKey["asn:4134"]
	if !ok || asn.Label != "AS4134" || asn.Name != "CHINANET-BACKBONE" || asn.Entries != 1 {
		t.Fatalf("asn:4134 集合信息不完整: %+v", asn)
	}
	if len(asn.Refs) != 1 || asn.Refs[0].List != "deny_entries" {
		t.Fatalf("asn:4134 应被 deny_entries 引用: %+v", asn.Refs)
	}

	// 国家候选：库里三个国家都在，未生成的不隐藏。
	cc := map[string]geoCountryOption{}
	for _, c := range v.Countries {
		cc[c.Code] = c
	}
	if c := cc["CN"]; !c.Generated || c.Entries != 2 || c.Name != "China" {
		t.Fatalf("CN 应显示已生成 2 条: %+v", c)
	}
	if c := cc["JP"]; c.Generated || c.Name != "Japan" || !c.HasLib {
		t.Fatalf("JP 未生成但应出现在清单里: %+v", c)
	}

	// ASN 候选：默认只回已生成/被引用的；搜索才去扫整库。
	if len(v.ASNs) != 1 || v.ASNs[0].ASN != 4134 || !v.ASNs[0].Generated || !v.ASNs[0].InLibrary {
		t.Fatalf("默认 ASN 清单应只有已生成的 4134: %+v", v.ASNs)
	}
	if v.ASNTotal != 2 {
		t.Fatalf("ASN 库应有 2 个候选，实际 %d", v.ASNTotal)
	}
	found := s.geoCollectionsView("13335")
	if len(found.ASNs) != 1 || found.ASNs[0].ASN != 13335 || found.ASNs[0].Generated ||
		!found.ASNs[0].InLibrary || found.ASNs[0].Name != "CLOUDFLARENET" {
		t.Fatalf("按编号搜索应命中未生成的 13335: %+v", found.ASNs)
	}
	byName := s.geoCollectionsView("cloudflare")
	if len(byName.ASNs) != 1 || byName.ASNs[0].ASN != 13335 {
		t.Fatalf("按机构名搜索应命中 13335: %+v", byName.ASNs)
	}
	if v.TotalEntries != 3 {
		t.Fatalf("总条数应为 3，实际 %d", v.TotalEntries)
	}
}

func TestGeoCollectionDeleteNeedsConfirmWhenReferenced(t *testing.T) {
	s := newSettingsTestServer(t)
	seedGeoState(t, s, map[string][]string{"cn": {"1.0.0.0/24"}})
	writePolicyFile(t, s, map[string]any{
		"table":         s.Cfg.Firewall.Table,
		"allow_entries": []any{map[string]any{"countries": []string{"CN"}}},
	})

	rec := postJSON(t, s.handleGeoCollections, `{"action":"delete","key":"cn"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("被引用的集合删除应 409，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		NeedConfirm bool               `json:"need_confirm"`
		Refs        []geoCollectionRef `json:"refs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.NeedConfirm || len(resp.Refs) != 1 || resp.Refs[0].List != "allow_entries" {
		t.Fatalf("409 应回引用范围: %s", rec.Body.String())
	}

	rec = postJSON(t, s.handleGeoCollections, `{"action":"delete","key":"cn","confirm":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("确认后应删除成功，实际 %d: %s", rec.Code, rec.Body.String())
	}
	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Geo["cn"]; ok {
		t.Fatalf("cn 应已从状态库删除: %+v", st.Geo)
	}
}

func TestCollectionSuspicionThresholds(t *testing.T) {
	cases := []struct {
		name     string
		expected int
		entries  int
		want     bool
	}{
		{"江苏 CN 实测 766/19824", 19824, 766, true},
		{"全国 CN 19780/19824", 19824, 19780, false},
		{"库内行数太小不判异常", 199, 1, false},
		{"刚过 5% 不判异常", 1000, 60, false},
		{"低于 5% 判异常", 1000, 40, true},
		{"空集合不判异常", 19824, 0, false},
	}
	for _, c := range cases {
		got, why := collectionSuspicion(c.expected, c.entries, geo.KindCountry)
		if got != c.want {
			t.Fatalf("%s：suspicious=%v，期望 %v（%s）", c.name, got, c.want, why)
		}
		if got && !strings.Contains(why, "%") {
			t.Fatalf("%s：说明里应带占比，实际 %q", c.name, why)
		}
	}
}

// TestGeoCollectionsFlagsPartialCountryCollection 复现线上场景：
// 库里 CN 有 1000 行（全国），state 里的 cn 只有 10 条（按省筛过），
// 且被白名单引用 —— 必须给出 suspicious 标记与顶格警告。
func TestGeoCollectionsFlagsPartialCountryCollection(t *testing.T) {
	s := newSettingsTestServer(t)
	var rows strings.Builder
	for i := 0; i < 1000; i++ {
		rows.WriteString("1.0.0.0,1.0.0.255,AS,Asia,CN,China,JIANGSU,Nanjing,32.0,118.8\n")
	}
	rows.WriteString("2.0.0.0,2.0.0.255,AS,Asia,JP,Japan,Tokyo,Tokyo,35.6,139.6\n")
	writeGeoLibrary(t, s, geo.KindCountry, rows.String())
	seedGeoState(t, s, map[string][]string{"cn": {"1.0.0.0/24"}})
	writePolicyFile(t, s, map[string]any{
		"table":         s.Cfg.Firewall.Table,
		"allow_entries": []any{map[string]any{"countries": []string{"CN"}}},
	})

	v := s.geoCollectionsView("")
	var cn geoCollectionItem
	for _, c := range v.Collections {
		if c.Key == "cn" {
			cn = c
		}
	}
	if !cn.Suspicious || cn.Expected != 1000 || cn.ExpectedLibrary != geo.KindCountry {
		t.Fatalf("cn 应被标记条数偏低且带库内行数: %+v", cn)
	}
	if !strings.Contains(cn.Suspicion, "0.1%") {
		t.Fatalf("说明应给出占比 0.1%%，实际 %q", cn.Suspicion)
	}
	if len(cn.Refs) != 1 {
		t.Fatalf("cn 应被白名单引用: %+v", cn.Refs)
	}
	found := false
	for _, w := range v.Warnings {
		if strings.Contains(w, "条数偏低") && strings.Contains(w, "重建") {
			found = true
		}
	}
	if !found {
		t.Fatalf("被引用的残缺集合应产生顶格警告: %+v", v.Warnings)
	}

	// 全国规模（接近库内行数）不应误报。
	seedGeoState(t, s, map[string][]string{"cn": buildCNEntries(999)})
	v = s.geoCollectionsView("")
	for _, c := range v.Collections {
		if c.Key == "cn" && c.Suspicious {
			t.Fatalf("全国规模集合不应被标记: %+v", c)
		}
	}
}

// buildCNEntries 造 n 条互不相同的 /24 前缀，模拟“全国集合”。
func buildCNEntries(n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, "10."+strconv.Itoa(i/256)+"."+strconv.Itoa(i%256)+".0/24")
	}
	return out
}

func TestGeoCollectionRebuildFromLibrary(t *testing.T) {
	s := newSettingsTestServer(t)
	writeGeoLibrary(t, s, geo.KindCountry,
		"1.0.0.0,1.0.0.255,AS,Asia,CN,China,Beijing,Beijing,39.9,116.4\n")
	seedGeoState(t, s, map[string][]string{"cn": {"9.9.9.0/24"}})

	rec := postJSON(t, s.handleGeoCollections, `{"action":"rebuild","key":"cn"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("重建应 202，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Job jobState `json:"job"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	job := waitJob(t, s.handleGeoBuildStatus, resp.Job.ID)
	if job.Status != jobDone {
		t.Fatalf("重建任务应成功，实际 %s: %s", job.Status, job.Error)
	}
	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	g, ok := st.Geo["cn"]
	if !ok || len(g.Entries) != 1 || g.Entries[0] != "1.0.0.0/24" {
		t.Fatalf("重建后 cn 应为库里的 1.0.0.0/24，实际 %+v", g)
	}
}

func TestGeoCollectionRebuildRejectsCustomKey(t *testing.T) {
	s := newSettingsTestServer(t)
	seedGeoState(t, s, map[string][]string{"my-set": {"1.0.0.0/24"}})
	rec := postJSON(t, s.handleGeoCollections, `{"action":"rebuild","key":"my-set"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "没有记录层级参数") {
		t.Fatalf("无参数旧键应 400 并说明无法还原层级，实际 %d: %s", rec.Code, rec.Body.String())
	}
}

func TestPolicySourceEntriesRejectsMissingCollection(t *testing.T) {
	s := newSettingsTestServer(t)
	rec := postJSON(t, s.handlePolicyEntries, `{"list":"allow_entries","add_entries":[{"countries":["JP"]}],"apply":false}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("缺集合的国家条目应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "JP") || !strings.Contains(rec.Body.String(), "还没有集合") {
		t.Fatalf("错误应点名 JP: %s", rec.Body.String())
	}

	// ASN 缺集合同样要逐项报错。
	rec = postJSON(t, s.handlePolicyEntries, `{"list":"deny_entries","add_entries":[{"asns":[64500]}],"apply":false}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "64500") {
		t.Fatalf("缺集合的 ASN 条目应 400 并点名 64500，实际 %d: %s", rec.Code, rec.Body.String())
	}

	// 生成集合后同一请求应当成功，且写入 allow_entries。
	seedGeoState(t, s, map[string][]string{"jp": {"2.0.0.0/24"}})
	rec = postJSON(t, s.handlePolicyEntries, `{"list":"allow_entries","add_entries":[{"countries":["JP"]}],"apply":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("有集合后应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	raw, err := os.ReadFile(policy.BasePolicyPath(s.Paths.PolicyDir))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		AllowEntries []struct {
			Countries []string `json:"countries"`
		} `json:"allow_entries"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.AllowEntries) != 1 || len(doc.AllowEntries[0].Countries) != 1 || doc.AllowEntries[0].Countries[0] != "JP" {
		t.Fatalf("fw.json 未写入国家条目：%s", raw)
	}
}
