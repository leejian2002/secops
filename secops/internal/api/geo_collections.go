// geo_collections.go：地理集合仓库。
//
// 地理卡原来只能“生成集合”，看不出生成了哪些、被哪条策略引用、能不能删/重建。
// 这里把 state.Geo 暴露成一份可运维的清单：
//   - GET  /api/v1/geo/collections?q=  → 集合清单 + 策略引用 + 国家/ASN 候选（含条数）
//   - POST /api/v1/geo/collections     → {action:delete|rebuild, key, confirm}
//
// 删除只改 state，不碰内核：已生效的规则不会因为删集合而变化，但引用它的条目
// 下次应用会编译失败。所以删除前必须把“哪些条目会缺集合”明确回给界面。

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/geo"
	"secops/internal/store"
)

// geoCollectionRef 是“某条策略条目引用了这个集合”。
type geoCollectionRef struct {
	List  string `json:"list"`
	Index int    `json:"index"`
	Text  string `json:"text"`
}

// geoCollectionItem 是一个已生成的集合（state.Geo 的一项）。
type geoCollectionItem struct {
	Key     string             `json:"key"`
	Kind    string             `json:"kind"`
	Label   string             `json:"label"`
	Name    string             `json:"name,omitempty"`
	Entries int                `json:"entries"`
	BuiltAt string             `json:"built_at"`
	Source  string             `json:"source"`
	Mode    string             `json:"mode"`
	Library string             `json:"library_kind,omitempty"`
	HasLib  bool               `json:"library_present"`
	Rebuild bool               `json:"rebuildable"`
	Refs    []geoCollectionRef `json:"refs"`
	// Level：0=国家，1=省/州，2=市；ParentKey 供界面展示父子关系。
	Level int `json:"level"`
	// Country 是两位国家码：界面按国家分组，避免前端反解层级键。
	Country string `json:"country,omitempty"`
	// ParentKey 是上一级集合键（省级为 cn，市级为 cn-jiangsu）。
	ParentKey string `json:"parent_key,omitempty"`
	// 旧数据没有 params，无法确认当时是国家级还是省/市级。
	LegacyUnknown bool   `json:"legacy_unknown"`
	LegacyWhy     string `json:"legacy_why,omitempty"`
	// 条数体检：Expected 是库内该国家/ASN 的网段行数，Suspicious 表示集合明显偏小
	// （典型原因：按省/市筛过却仍以国家键保存，应用后只覆盖一小块）。
	Expected        int    `json:"expected,omitempty"`
	ExpectedLibrary string `json:"expected_library,omitempty"`
	Suspicious      bool   `json:"suspicious"`
	Suspicion       string `json:"suspicion,omitempty"`
	// sortKey 只用于排序：国家 → 层级 → 名称，不参与 JSON。
	sortKey string
}

// geoCountryOption 是国家下拉的一项：有集合就带条数，没集合置灰但仍在列表里。
type geoCountryOption struct {
	Code      string `json:"code"`
	Name      string `json:"name,omitempty"`
	Key       string `json:"key"`
	Generated bool   `json:"generated"`
	Entries   int    `json:"entries"`
	HasLib    bool   `json:"library_present"`
}

// geoASNOption 是 ASN 下拉的一项。
type geoASNOption struct {
	ASN        int    `json:"asn"`
	Name       string `json:"name,omitempty"`
	Key        string `json:"key"`
	Generated  bool   `json:"generated"`
	Entries    int    `json:"entries"`
	InLibrary  bool   `json:"in_library"`
	Referenced bool   `json:"referenced"`
}

type geoCollectionsView struct {
	Collections  []geoCollectionItem `json:"collections"`
	Countries    []geoCountryOption  `json:"countries"`
	ASNs         []geoASNOption      `json:"asns"`
	ASNTotal     int                 `json:"asn_total"`
	TotalEntries int                 `json:"total_entries"`
	Warnings     []string            `json:"warnings,omitempty"`
}

func (s *Server) handleGeoCollections(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.geoCollectionsView(r.URL.Query().Get("q")))
	case http.MethodPost:
		s.handleGeoCollectionOp(w, r)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET/POST")
	}
}

// collectionKindInfo 把集合键翻译成“是什么、怎么重建”。
// 新键是层级 slug（cn / cn-jiangsu / cn-jiangsu-nanjing）；旧 city:<cc> 保持兼容。
func collectionKindInfo(key string) (kind, label, cc string, asn int, libraryKind string) {
	k := strings.ToLower(strings.TrimSpace(key))
	switch {
	case strings.HasPrefix(k, "asn:"):
		if n, err := strconv.Atoi(strings.TrimPrefix(k, "asn:")); err == nil && n > 0 {
			return "asn", fmt.Sprintf("AS%d", n), "", n, geo.KindASN
		}
		return "custom", key, "", 0, ""
	case strings.HasPrefix(k, "city:"):
		c := strings.ToUpper(strings.TrimPrefix(k, "city:"))
		if len(c) == 2 {
			return "country", c, c, 0, geo.KindCity
		}
		return "custom", key, "", 0, ""
	}
	if c, _, ok := geo.SplitCollectionKey(k); ok {
		return "country", strings.ToUpper(k), c, 0, geo.KindCountry
	}
	return "custom", key, "", 0, ""
}

// effectiveCollectionLibrary 决定重建某个集合时该用哪份库：
// 普通国家键优先 Country 库，只有 City 库时退而用它（仍然能按国家聚合）。
func (s *Server) effectiveCollectionLibrary(kind, libKind string) string {
	if kind == "country" && libKind == geo.KindCountry {
		if s.geoLibraryUsable(geo.KindCountry) {
			return geo.KindCountry
		}
		if s.geoLibraryUsable(geo.KindCity) {
			return geo.KindCity
		}
	}
	return libKind
}

// geoLibraryUsable 判断某类库是否可用来重建集合。
func (s *Server) geoLibraryUsable(kind string) bool {
	if kind == "" {
		return false
	}
	fi, err := os.Stat(s.geoFileForKind(kind))
	return err == nil && fi.Mode().IsRegular() && fi.Size() > 0
}

// collectionRefs 扫一遍策略条目，得到“集合键 → 引用它的条目”。
// 国家按小写国家码归并（city:<cc> 与国家集合共用同一批引用），ASN 用 asn:<号>。
func (s *Server) collectionRefs() (map[string][]geoCollectionRef, []string) {
	refs := map[string][]geoCollectionRef{}
	var warnings []string
	doc, err := s.loadPolicyDoc()
	if err != nil {
		return refs, []string{"读取策略文件失败：" + err.Error()}
	}
	for _, list := range []string{"allow_entries", "deny_entries"} {
		entries, err := docSourceEntries(doc[list])
		if err != nil {
			warnings = append(warnings, list+" 结构不合法："+err.Error())
			continue
		}
		for i, e := range entries {
			text := describeEntry(e)
			for _, raw := range e.Countries {
				cc := strings.ToLower(strings.TrimSpace(raw))
				if cc == "" {
					continue
				}
				refs[cc] = append(refs[cc], geoCollectionRef{List: list, Index: i + 1, Text: text})
			}
			for _, n := range e.ASNs {
				k := fmt.Sprintf("asn:%d", n)
				refs[k] = append(refs[k], geoCollectionRef{List: list, Index: i + 1, Text: text})
			}
		}
	}
	for k := range refs {
		sort.SliceStable(refs[k], func(i, j int) bool {
			if refs[k][i].List != refs[k][j].List {
				return refs[k][i].List < refs[k][j].List
			}
			return refs[k][i].Index < refs[k][j].Index
		})
	}
	return refs, warnings
}

func (s *Server) geoCollectionsView(q string) geoCollectionsView {
	v := geoCollectionsView{
		Collections: []geoCollectionItem{},
		Countries:   []geoCountryOption{},
		ASNs:        []geoASNOption{},
	}
	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		v.Warnings = append(v.Warnings, "读取状态库失败："+err.Error())
		st = &store.State{Geo: map[string]store.GeoState{}}
	}
	countryLib := s.geoLibraryUsable(geo.KindCountry)
	cityLib := s.geoLibraryUsable(geo.KindCity)

	countryCat, err := s.geoCatalogFor(geo.KindCountry)
	catKind := geo.KindCountry
	if err != nil {
		v.Warnings = append(v.Warnings, "读取国家库失败："+err.Error())
	}
	if len(countryCat.Countries) == 0 && cityLib {
		if c, err := s.geoCatalogFor(geo.KindCity); err == nil && len(c.Countries) > 0 {
			countryCat = c
			catKind = geo.KindCity
		} else if err != nil {
			v.Warnings = append(v.Warnings, "读取 City 库失败："+err.Error())
		}
	}
	asnCat, err := s.geoCatalogFor(geo.KindASN)
	if err != nil {
		v.Warnings = append(v.Warnings, "读取 ASN 库失败："+err.Error())
	}
	if !countryLib && !cityLib {
		v.Warnings = append(v.Warnings, "还没有可用的 Country/City 库：国家下拉为空，先在下方『库与下载』里装库")
	}

	refs, rw := s.collectionRefs()
	v.Warnings = append(v.Warnings, rw...)

	// 已生成的国家级集合：cc → 实际键。省/市集合不再折算成国家级条数。
	genCC := map[string]string{}
	genCCCount := map[string]int{}
	genASN := map[int]int{}
	for key, g := range st.Geo {
		kind, _, cc, asn, _ := collectionKindInfo(key)
		switch kind {
		case "asn":
			genASN[asn] += len(g.Entries)
		case "country":
			if g.Params != nil && (g.Params.Province != "" || g.Params.City != "") {
				continue
			}
			lk := strings.ToLower(cc)
			cur, ok := genCC[lk]
			if !ok || (strings.ToLower(key) == lk && cur != lk) {
				genCC[lk] = key
				genCCCount[lk] = len(g.Entries)
			}
		}
	}
	v.TotalEntries = 0
	for _, g := range st.Geo {
		v.TotalEntries += len(g.Entries)
	}

	// ---------- 集合清单 ----------
	for key, g := range st.Geo {
		kind, label, cc, asn, libKind := collectionKindInfo(key)
		level := 0
		countryCode := strings.ToUpper(cc)
		parent := ""
		if kind == "country" && g.Params != nil {
			countryCode = strings.ToUpper(g.Params.Country)
			label = geo.CollectionLabel(countryCode, g.Params.Province, g.Params.City)
			switch {
			case g.Params.City != "":
				level = 2
				parent, _ = geo.CollectionKey(countryCode, g.Params.Province, "")
			case g.Params.Province != "":
				level = 1
				parent, _ = geo.CollectionKey(countryCode, "", "")
			}
			libKind = geo.KindCountry
			if level > 0 {
				libKind = geo.KindCity
			}
		} else if kind == "country" {
			label = strings.ToUpper(key)
		}
		libKind = s.effectiveCollectionLibrary(kind, libKind)
		item := geoCollectionItem{
			Key: key, Kind: kind, Label: label, Level: level, ParentKey: parent,
			Entries: len(g.Entries), Source: g.Source, Mode: g.Mode,
			Library: libKind, HasLib: s.geoLibraryUsable(libKind),
			Refs: []geoCollectionRef{},
		}
		if kind == "country" {
			item.Country = countryCode
		}
		if kind == "country" {
			if level == 0 {
				item.Name = countryCat.Countries[countryCode]
				item.Expected, item.ExpectedLibrary = countryCat.CountryRows[countryCode], catKind
			}
			item.Refs = refs[strings.ToLower(key)]
		} else if kind == "asn" {
			item.Name = asnCat.ASNs[asn]
			item.Refs = refs[key]
			item.Expected, item.ExpectedLibrary = asnCat.ASNRows[asn], geo.KindASN
		}
		// 只对“国家级”集合做条数体检：省/市集合天然比全国小，不应误报。
		if item.Expected > 0 && (kind != "country" || level == 0) {
			if bad, why := collectionSuspicion(item.Expected, item.Entries, item.ExpectedLibrary); bad {
				item.Suspicious, item.Suspicion = true, why
			}
		}
		if kind == "country" && level == 0 && g.Params == nil && item.Suspicious {
			item.LegacyUnknown = true
			item.LegacyWhy = "旧数据：没有记录生成时的省/市筛选参数，无法确认它是不是全国；请『按全国重建』或『弃用』"
		}
		if item.Refs == nil {
			item.Refs = []geoCollectionRef{}
		}
		item.BuiltAt = ""
		if !g.BuiltAt.IsZero() {
			item.BuiltAt = g.BuiltAt.UTC().Format(time.RFC3339)
		}
		item.Rebuild = kind != "custom" && item.HasLib
		rank := map[string]int{"country": 0, "asn": 1, "custom": 2}[kind]
		item.sortKey = fmt.Sprintf("%d|%s|%d|%s", rank, countryCode, level, strings.ToLower(label))
		v.Collections = append(v.Collections, item)
	}
	sort.SliceStable(v.Collections, func(i, j int) bool {
		return v.Collections[i].sortKey < v.Collections[j].sortKey
	})
	// 被策略引用却明显偏小 / 来源不明的集合最危险：界面要顶格提醒。
	for _, c := range v.Collections {
		if len(c.Refs) == 0 {
			continue
		}
		if c.Suspicious {
			v.Warnings = append(v.Warnings, fmt.Sprintf(
				"集合 %s 条数偏低（%d 条，%s）：仍被 %d 条策略条目引用，应用后只会覆盖这一部分；确认后请点「重建」生成完整集合并重新应用",
				c.Label, c.Entries, c.Suspicion, len(c.Refs)))
		}
		if c.LegacyUnknown {
			v.Warnings = append(v.Warnings, fmt.Sprintf(
				"集合 %s 来源不明（%d 条）：仍被 %d 条策略条目引用，无法确认是否完整；请『按全国重建』或改用带层级的新集合",
				c.Label, c.Entries, len(c.Refs)))
		}
	}

	// ---------- 国家候选 ----------
	codes := map[string]bool{}
	for cc := range countryCat.Countries {
		codes[cc] = true
	}
	for cc := range genCC {
		codes[strings.ToUpper(cc)] = true
	}
	sortedCodes := make([]string, 0, len(codes))
	for cc := range codes {
		sortedCodes = append(sortedCodes, cc)
	}
	sort.Strings(sortedCodes)
	for _, cc := range sortedCodes {
		lk := strings.ToLower(cc)
		opt := geoCountryOption{
			Code: cc, Name: countryCat.Countries[cc],
			Key: lk, HasLib: countryLib || cityLib,
		}
		if k, ok := genCC[lk]; ok {
			opt.Key = k
			opt.Generated = true
			opt.Entries = genCCCount[lk]
		}
		v.Countries = append(v.Countries, opt)
	}

	// ---------- ASN 候选 ----------
	// 不传 q 时只回“已生成 + config 里点名 + 策略引用了却没生成”的小集合；
	// 传 q 才去扫整份 ASN 库，避免把十万级 ASN 一次性塞给浏览器。
	base := map[int]bool{}
	for n := range genASN {
		base[n] = true
	}
	for _, n := range s.Cfg.Geo.ASNs {
		base[n] = true
	}
	for k := range refs {
		if strings.HasPrefix(k, "asn:") {
			if n, err := strconv.Atoi(strings.TrimPrefix(k, "asn:")); err == nil && n > 0 {
				base[n] = true
			}
		}
	}
	matched := base
	if qt := strings.TrimSpace(q); qt != "" {
		matched = matchASNs(qt, base, asnCat.ASNs)
	}
	asnList := make([]int, 0, len(matched))
	for n := range matched {
		asnList = append(asnList, n)
	}
	sort.Ints(asnList)
	for _, n := range asnList {
		name, inLib := asnCat.ASNs[n]
		opt := geoASNOption{
			ASN: n, Name: name, Key: fmt.Sprintf("asn:%d", n),
			InLibrary: inLib, Referenced: len(refs[fmt.Sprintf("asn:%d", n)]) > 0,
		}
		if cnt, ok := genASN[n]; ok {
			opt.Generated = true
			opt.Entries = cnt
		}
		v.ASNs = append(v.ASNs, opt)
	}
	v.ASNTotal = len(asnCat.ASNs)
	return v
}

// matchASNs 在库里按“数字/AS 前缀/机构名”搜索，最多回 40 条。
func matchASNs(q string, base map[int]bool, catalog map[int]string) map[int]bool {
	out := map[int]bool{}
	ql := strings.ToLower(strings.TrimSpace(q))
	numText := strings.TrimPrefix(strings.TrimPrefix(ql, "as"), " ")
	want, hasNum := 0, false
	if n, err := strconv.Atoi(numText); err == nil && n > 0 {
		want, hasNum = n, true
	}
	match := func(n int, name string) bool {
		if hasNum && n == want {
			return true
		}
		if hasNum && strings.HasPrefix(strconv.Itoa(n), numText) {
			return true
		}
		return name != "" && strings.Contains(strings.ToLower(name), ql)
	}
	for n := range base {
		if match(n, catalog[n]) {
			out[n] = true
		}
	}
	for n, name := range catalog {
		if len(out) >= 40 {
			break
		}
		if match(n, name) {
			out[n] = true
		}
	}
	if len(out) > 40 {
		trimmed := make(map[int]bool, 40)
		keys := make([]int, 0, len(out))
		for n := range out {
			keys = append(keys, n)
		}
		sort.Ints(keys)
		for _, n := range keys[:40] {
			trimmed[n] = true
		}
		out = trimmed
	}
	return out
}

// 条数体检的门槛：库内目标至少 200 行才比较（小国/小 ASN 行数天然少，不判异常），
// 集合条数不足库内行数的 5% 视为“疑似按省/市筛过”，与实测的江苏 CN（766/19824≈3.9%）一致。
const (
	suspicionMinExpected = 200
	suspicionRatio       = 0.05
)

func geoLibLabel(kind string) string {
	switch kind {
	case geo.KindCity:
		return "City"
	case geo.KindASN:
		return "ASN"
	default:
		return "Country"
	}
}

// collectionSuspicion 判断集合条数是否明显小于库内该目标的行数。
// 返回的说明只陈述可核对的事实，具体原因（省/市筛选）留给用户确认。
func collectionSuspicion(expected, entries int, libKind string) (bool, string) {
	if expected < suspicionMinExpected || entries <= 0 {
		return false, ""
	}
	ratio := float64(entries) / float64(expected)
	if ratio >= suspicionRatio {
		return false, ""
	}
	return true, fmt.Sprintf("库内该目标共 %d 条网段记录，本集合只有 %d 条（%.1f%%），可能按省/市或单城市筛选生成",
		expected, entries, ratio*100)
}

// ---------- 删除 / 重建 ----------

type geoCollectionOp struct {
	Action  string `json:"action"`
	Key     string `json:"key"`
	Confirm bool   `json:"confirm"`
}

func (s *Server) handleGeoCollectionOp(w http.ResponseWriter, r *http.Request) {
	var req geoCollectionOp
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	key := strings.TrimSpace(req.Key)
	if key == "" {
		writeErr(w, http.StatusBadRequest, "缺少 key")
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "delete":
		s.deleteGeoCollection(w, r, key, req.Confirm)
	case "rebuild":
		s.rebuildGeoCollection(w, r, key)
	default:
		writeErr(w, http.StatusBadRequest, "action 只支持 delete|rebuild")
	}
}

func (s *Server) deleteGeoCollection(w http.ResponseWriter, r *http.Request, key string, confirm bool) {
	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取状态库失败："+err.Error())
		return
	}
	g, ok := st.Geo[key]
	if !ok {
		writeErr(w, http.StatusNotFound, "没有这个集合："+key)
		return
	}
	refs, _ := s.collectionRefs()
	kind, _, _, asn, _ := collectionKindInfo(key)
	affected := refs[key]
	if kind == "country" {
		affected = refs[strings.ToLower(key)]
	} else if kind == "asn" {
		affected = refs[fmt.Sprintf("asn:%d", asn)]
	}
	if affected == nil {
		affected = []geoCollectionRef{}
	}
	if len(affected) > 0 && !confirm {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": fmt.Sprintf("集合 %s 被 %d 条策略条目引用：删除后这些条目会缺集合（下次应用会失败）。确认删除请带 confirm=true",
				key, len(affected)),
			"need_confirm": true,
			"key":          key,
			"refs":         affected,
		})
		return
	}
	entries := len(g.Entries)
	delete(st.Geo, key)
	if err := st.Save(s.Paths.StatePath); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存状态库失败："+err.Error())
		return
	}
	s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "geo.collection.delete", Target: key, Result: "ok",
		Detail: map[string]any{"entries": entries, "refs": len(affected)}})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "key": key, "deleted_entries": entries, "refs": affected,
		"hint": "集合已从状态库删除。已生效的内核规则不变；引用它的条目在重新生成集合并应用前会编译失败。",
	})
}

func (s *Server) rebuildGeoCollection(w http.ResponseWriter, r *http.Request, key string) {
	kind, label, cc, asn, libKind := collectionKindInfo(key)
	if kind == "custom" {
		writeErr(w, http.StatusBadRequest, "自定义集合键无法一键重建：请用下方『本地 CSV 构建』按原参数重新生成")
		return
	}
	st, serr := store.Load(s.Paths.StatePath)
	if serr != nil {
		writeErr(w, http.StatusInternalServerError, "读取状态库失败："+serr.Error())
		return
	}
	g := st.Geo[key]
	province, city := "", ""
	if kind == "country" {
		if g.Params != nil {
			cc = strings.ToUpper(g.Params.Country)
			province, city = g.Params.Province, g.Params.City
			label = geo.CollectionLabel(cc, province, city)
		} else if len(key) != 2 {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf(
				"旧键 %s 没有记录层级参数，无法安全重建：请按国家/省/市重新生成（会使用带层级的新键）", key))
			return
		}
		// 旧的两字母键（如 cn）按下“按全国重建”处理。
		libKind = s.effectiveCollectionLibrary(kind, geo.KindCountry)
		if province != "" || city != "" {
			libKind = geo.KindCity
		}
	}
	libKind = s.effectiveCollectionLibrary(kind, libKind)
	file := s.geoFileForKind(libKind)
	fi, err := os.Stat(file)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf(
			"缺 %s 库，不能重建 %s：先下载/安装该库。找不到 %s", geo.EditionFor(libKind), key, file))
		return
	}
	var countries []string
	var asns []int
	if kind == "asn" {
		asns = []int{asn}
	} else {
		countries = []string{cc}
	}
	job, jerr := s.launchGeoBuild(remoteActor(r), file, libKind, countries, asns, "", province, city, false, s.Cfg.Geo.Mode)
	if jerr != nil {
		writeErr(w, http.StatusConflict, jerr.Error())
		return
	}
	refs, _ := s.collectionRefs()
	affected := refs[key]
	if kind == "country" {
		affected = refs[strings.ToLower(key)]
	} else if kind == "asn" {
		affected = refs[fmt.Sprintf("asn:%d", asn)]
	}
	if affected == nil {
		affected = []geoCollectionRef{}
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok": true, "key": key, "label": label, "job": job, "refs": affected,
		"hint": "重建在后台执行：旧集合在新结果写入前一直有效；生成后仍需重新应用策略才会作用到内核。",
	})
}
