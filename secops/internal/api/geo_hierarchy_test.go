package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"secops/internal/config"
	"secops/internal/geo"
	"secops/internal/store"
)

// writeCityLibrary 装一份最小的 City 库：Jiangsu 两个城市 + Beijing 一个城市。
func writeCityLibrary(t *testing.T, s *Server) {
	t.Helper()
	path := config.GeoLibraryFile(s.Paths.StateDir, geo.KindCity)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	rows := "first_ip,last_ip,continent_code,continent_name,country_code,country_name,state_prov,city_name,lat,lon\n" +
		"1.0.0.0,1.0.0.255,AS,Asia,CN,China,Jiangsu,Nanjing,32.0,118.8\n" +
		"2.0.0.0,2.0.0.255,AS,Asia,CN,China,Jiangsu,Suzhou,31.3,120.6\n" +
		"3.0.0.0,3.0.0.255,AS,Asia,CN,China,Beijing,Beijing,39.9,116.4\n"
	if err := os.WriteFile(path, []byte(rows), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := geo.SaveMeta(filepath.Dir(path), geo.Meta{Kind: geo.KindCity, BuildDate: "20261212", Blocks: 3}); err != nil {
		t.Fatal(err)
	}
}

func buildGeo(t *testing.T, s *Server, body string) {
	t.Helper()
	rec := postJSON(t, s.handleGeoBuild, body)
	if rec.Code != 202 {
		t.Fatalf("构建请求应 202，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Job jobState `json:"job"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	job := waitJob(t, s.handleGeoBuildStatus, resp.Job.ID)
	if job.Status != jobDone {
		t.Fatalf("构建失败：%s", job.Error)
	}
}

func TestGeoBuildHierarchicalKeysDoNotOverwrite(t *testing.T) {
	s := newSettingsTestServer(t)
	writeCityLibrary(t, s)

	buildGeo(t, s, `{"kind":"city","countries":["CN"],"province":"Jiangsu"}`)
	buildGeo(t, s, `{"kind":"city","countries":["CN"],"province":"Jiangsu","city":"Nanjing"}`)
	buildGeo(t, s, `{"kind":"city","countries":["CN"],"province":"Beijing"}`)

	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		entries int
		prov    string
		city    string
	}{
		"cn-jiangsu":         {2, "Jiangsu", ""},
		"cn-jiangsu-nanjing": {1, "Jiangsu", "Nanjing"},
		"cn-beijing":         {1, "Beijing", ""},
	}
	for key, w := range want {
		g, ok := st.Geo[key]
		if !ok {
			t.Fatalf("缺少集合 %s，现有 %v", key, keysOf(st.Geo))
		}
		if len(g.Entries) != w.entries {
			t.Fatalf("%s 应有 %d 条前缀，实际 %d", key, w.entries, len(g.Entries))
		}
		if g.Params == nil || g.Params.Province != w.prov || g.Params.City != w.city || g.Params.Country != "CN" {
			t.Fatalf("%s 的参数记录不对: %+v", key, g.Params)
		}
	}
	// 关键：生成市级集合不能覆盖省级集合。
	if g := st.Geo["cn-jiangsu"]; len(g.Entries) != 2 {
		t.Fatalf("生成 cn-jiangsu-nanjing 后，cn-jiangsu 被改成了 %d 条", len(g.Entries))
	}
}

func keysOf(m map[string]store.GeoState) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestGeoHierarchyEndpoint(t *testing.T) {
	s := newSettingsTestServer(t)
	writeCityLibrary(t, s)
	buildGeo(t, s, `{"kind":"city","countries":["CN"],"province":"Jiangsu","city":"Nanjing"}`)

	req := httptest.NewRequest("GET", "/api/v1/geo/hierarchy?country=CN", nil)
	rec := httptest.NewRecorder()
	s.handleGeoHierarchy(rec, req)
	if rec.Code != 200 {
		t.Fatalf("层级接口应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var v geoHierarchyView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Provinces) != 2 {
		t.Fatalf("应有两个省/州，实际 %+v", v.Provinces)
	}
	var found bool
	for _, p := range v.Provinces {
		if p.Name != "Jiangsu" {
			continue
		}
		found = true
		if p.Key != "cn-jiangsu" || p.Generated {
			t.Fatalf("Jiangsu 节点应未生成（只生成了南京），实际 %+v", p)
		}
		if len(p.Cities) != 2 {
			t.Fatalf("Jiangsu 应有两个城市，实际 %+v", p.Cities)
		}
		for _, c := range p.Cities {
			if c.Name == "Nanjing" {
				if !c.Generated || c.Entries != 1 || c.Key != "cn-jiangsu-nanjing" {
					t.Fatalf("Nanjing 应已生成 1 条，实际 %+v", c)
				}
			}
		}
	}
	if !found {
		t.Fatalf("层级里没有 Jiangsu: %+v", v.Provinces)
	}
	if v.Name != "China" {
		t.Fatalf("国家名应来自库（City 库兜底）: %+v", v)
	}
}

// TestGeoCollectionsLegacyUnknown 旧的两字母集合没有 params，且条数明显偏小时，
// 必须标成“来源不明/可能不完整”，而不是继续冒充全国。
func TestGeoCollectionsLegacyUnknown(t *testing.T) {
	s := newSettingsTestServer(t)
	var rows strings.Builder
	for i := 0; i < 1000; i++ {
		rows.WriteString("1.0.0.0,1.0.0.255,AS,Asia,CN,China,Jiangsu,Nanjing,32.0,118.8\n")
	}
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
	if !cn.LegacyUnknown || !strings.Contains(cn.LegacyWhy, "旧数据") {
		t.Fatalf("旧 cn 应标来源不明: %+v", cn)
	}
	warned := false
	for _, w := range v.Warnings {
		if strings.Contains(w, "来源不明") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("被引用的来源不明集合应有顶格警告: %+v", v.Warnings)
	}

	// 带 params 的新集合即使是省/市，也不该按“国家级残缺”报警。
	seedGeoState(t, s, map[string][]string{"cn-jiangsu-nanjing": {"1.0.0.0/24"}})
	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	g := st.Geo["cn-jiangsu-nanjing"]
	g.Params = &store.GeoParams{Country: "CN", Province: "Jiangsu", City: "Nanjing"}
	st.Geo["cn-jiangsu-nanjing"] = g
	if err := st.Save(s.Paths.StatePath); err != nil {
		t.Fatal(err)
	}
	v = s.geoCollectionsView("")
	for _, c := range v.Collections {
		if c.Key == "cn-jiangsu-nanjing" {
			if c.Level != 2 || c.Suspicious || c.LegacyUnknown || c.ParentKey != "cn-jiangsu" {
				t.Fatalf("市级集合不应被当作残缺国家级集合: %+v", c)
			}
		}
	}
}
