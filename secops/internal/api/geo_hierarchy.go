// geo_hierarchy.go：省/市三级联动所需的层级清单。
//
// 数据来源是已装 City CSV 的 state_prov / city_name 两列（Country 库没有省字段）。
// 整库 500 多万行，扫一次要十几秒，所以结果按「文件签名」缓存到 state/geo/city-hierarchy.json：
// 库一换（大小或 mtime 变化）自动重扫。第一次打开联动会慢一次，之后都是本地 JSON。

package api

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"secops/internal/geo"
	"secops/internal/store"
)

type geoHierarchyCity struct {
	Name      string `json:"name"`
	Key       string `json:"key"`
	Generated bool   `json:"generated"`
	Entries   int    `json:"entries"`
}

type geoHierarchyProvince struct {
	Name      string             `json:"name"`
	Key       string             `json:"key"`
	Generated bool               `json:"generated"`
	Entries   int                `json:"entries"`
	Cities    []geoHierarchyCity `json:"cities"`
}

type geoHierarchyView struct {
	Country   string                 `json:"country"`
	Name      string                 `json:"name,omitempty"`
	Provinces []geoHierarchyProvince `json:"provinces"`
	Note      string                 `json:"note,omitempty"`
}

// geoHierarchyIndex 是落盘缓存：sig 与 City CSV 的 路径|大小|mtime 绑定。
type geoHierarchyIndex struct {
	Sig       string                          `json:"sig"`
	Countries map[string]*geoHierarchyCountry `json:"countries"`
}

type geoHierarchyCountry struct {
	Provinces map[string][]string `json:"provinces"` // 省/州 -> 城市（已排序去重）
}

func (s *Server) hierarchyCachePath() string {
	return filepath.Join(s.Paths.StateDir, "geo", "city-hierarchy.json")
}

func cityLibrarySig(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%s|%d|%d", path, fi.Size(), fi.ModTime().UnixNano())
}

// loadGeoHierarchy 返回 City 库的层级缓存（必要时扫描 + 落盘）。
func (s *Server) loadGeoHierarchy() (*geoHierarchyIndex, error) {
	file := s.geoFileForKind(geo.KindCity)
	sig := cityLibrarySig(file)
	if sig == "" {
		return &geoHierarchyIndex{Countries: map[string]*geoHierarchyCountry{}}, nil
	}
	s.geoHierMu.Lock()
	defer s.geoHierMu.Unlock()
	if s.geoHier != nil && s.geoHier.Sig == sig {
		return s.geoHier, nil
	}
	cachePath := s.hierarchyCachePath()
	if b, err := os.ReadFile(cachePath); err == nil {
		var idx geoHierarchyIndex
		if json.Unmarshal(b, &idx) == nil && idx.Sig == sig && idx.Countries != nil {
			s.geoHier = &idx
			return s.geoHier, nil
		}
	}
	idx, err := scanCityHierarchy(file, sig)
	if err != nil {
		return nil, err
	}
	s.geoHier = idx
	if b, err := json.Marshal(idx); err == nil {
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o750); err == nil {
			tmp := cachePath + ".tmp"
			if os.WriteFile(tmp, b, 0o640) == nil {
				_ = os.Rename(tmp, cachePath)
			}
		}
	}
	return idx, nil
}

func scanCityHierarchy(path, sig string) (*geoHierarchyIndex, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	idx := &geoHierarchyIndex{Sig: sig, Countries: map[string]*geoHierarchyCountry{}}
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	header, err := r.Read()
	if err != nil {
		return idx, nil
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.TrimSpace(strings.TrimPrefix(h, "\uFEFF"))] = i
	}
	ci, ok1 := col["country_code"]
	pi, ok2 := col["state_prov"]
	yi, ok3 := col["city_name"]
	if !ok1 || !ok2 || !ok3 {
		return nil, fmt.Errorf("%s 缺少 country_code/state_prov/city_name 列", filepath.Base(path))
	}
	raw := map[string]map[string]map[string]bool{}
	get := func(rec []string, i int) string {
		if i < 0 || i >= len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[i])
	}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		cc := strings.ToUpper(get(rec, ci))
		prov := get(rec, pi)
		city := get(rec, yi)
		if len(cc) != 2 || prov == "" || city == "" {
			continue
		}
		c := raw[cc]
		if c == nil {
			c = map[string]map[string]bool{}
			raw[cc] = c
		}
		if c[prov] == nil {
			c[prov] = map[string]bool{}
		}
		c[prov][city] = true
	}
	for cc, provs := range raw {
		hc := &geoHierarchyCountry{Provinces: map[string][]string{}}
		for prov, cities := range provs {
			list := make([]string, 0, len(cities))
			for c := range cities {
				list = append(list, c)
			}
			sort.Strings(list)
			hc.Provinces[prov] = list
		}
		idx.Countries[cc] = hc
	}
	return idx, nil
}

// handleGeoHierarchy 返回某个国家的省/市层级 + 已生成集合的层级信息。
func (s *Server) handleGeoHierarchy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	cc := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("country")))
	if len(cc) != 2 {
		writeErr(w, http.StatusBadRequest, "country 必须是两位国家码，如 CN")
		return
	}
	idx, err := s.loadGeoHierarchy()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取 City 库层级失败："+err.Error())
		return
	}
	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取状态库失败："+err.Error())
		return
	}
	// 已生成集合按层级键索引，界面据此显示"已生成 N 条 / 未生成"。
	gen := map[string]store.GeoState{}
	for key, g := range st.Geo {
		gen[strings.ToLower(key)] = g
	}
	view := geoHierarchyView{Country: cc, Provinces: []geoHierarchyProvince{}}
	if cat, err := s.geoCatalogFor(geo.KindCountry); err == nil {
		view.Name = cat.Countries[cc]
	}
	if view.Name == "" {
		if cat, err := s.geoCatalogFor(geo.KindCity); err == nil {
			view.Name = cat.Countries[cc]
		}
	}
	hc := idx.Countries[cc]
	if hc == nil {
		view.Note = "City 库里没有 " + cc + " 的省/市数据：只能按国家生成；也可以先检查 City 库是否已下载"
		writeJSON(w, http.StatusOK, view)
		return
	}
	mark := func(key string) (bool, int) {
		g, ok := gen[strings.ToLower(key)]
		return ok, len(g.Entries)
	}
	provNames := make([]string, 0, len(hc.Provinces))
	for p := range hc.Provinces {
		provNames = append(provNames, p)
	}
	sort.Strings(provNames)
	for _, p := range provNames {
		pkey, err := geo.CollectionKey(cc, p, "")
		if err != nil {
			continue
		}
		node := geoHierarchyProvince{Name: p, Key: pkey, Cities: []geoHierarchyCity{}}
		node.Generated, node.Entries = mark(pkey)
		for _, c := range hc.Provinces[p] {
			ckey, err := geo.CollectionKey(cc, p, c)
			if err != nil {
				continue
			}
			cn := geoHierarchyCity{Name: c, Key: ckey}
			cn.Generated, cn.Entries = mark(ckey)
			node.Cities = append(node.Cities, cn)
		}
		view.Provinces = append(view.Provinces, node)
	}
	if len(view.Provinces) == 0 {
		view.Note = "City 库里没有 " + cc + " 的省/市数据"
	}
	writeJSON(w, http.StatusOK, view)
}
