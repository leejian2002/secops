// geo_build.go：用本机 GeoIP CSV 构建国家集合（不联网）。
//
// 与在线下载共用同一份 state.Geo 结构与“重新应用后才真正生效”的语义；
// 解析大 CSV 可能几十秒，所以同样做成后台任务 + 状态轮询。

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/geo"
	"secops/internal/policy"
	"secops/internal/store"
)

const geoBuildJobKind = "geo.build"

type geoBuildReq struct {
	CSVPath string `json:"csv_path"`
	// Kind 是库类型：country（默认）|city|asn。
	Kind       string   `json:"kind"`
	Countries  []string `json:"countries"`
	ASNs       []int    `json:"asns"`
	Province   string   `json:"province"`
	City       string   `json:"city"`
	Key        string   `json:"key"`
	SkipHeader bool     `json:"skip_header"`
}

type geoBuildCountry struct {
	Key         string `json:"key"`
	Country     string `json:"country"`
	MatchedRows int    `json:"matched_rows"`
	TotalRows   int    `json:"total_rows"`
	Prefixes    int    `json:"prefixes"`
}

type geoBuildResult struct {
	CSVPath   string            `json:"csv_path"`
	Built     []string          `json:"built"`
	Countries []geoBuildCountry `json:"countries"`
	Warnings  []string          `json:"warnings,omitempty"`
	Note      string            `json:"note,omitempty"`
	// PolicyRefs 是"每个集合里有多少条前缀被当前策略的 geo 列表引用"，
	// PolicyTotal 是策略 geo 列表本身有多少条；界面据此告诉用户"生成完了但策略没引用"。
	PolicyRefs  map[string]int `json:"policy_refs,omitempty"`
	PolicyTotal int            `json:"policy_total"`
	PolicyNote  string         `json:"policy_note,omitempty"`
}

func (s *Server) handleGeoBuild(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	if !s.Cfg.GeoEnabled() {
		writeErr(w, http.StatusBadRequest, "GeoIP 已在管理台关闭：先打开开关再构建")
		return
	}
	var req geoBuildReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 32<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	kind, err := geo.NormalizeKind(req.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	csvPath := strings.TrimSpace(req.CSVPath)
	if csvPath == "" {
		csvPath = s.geoFileForKind(kind)
	}
	csvPath, err = cleanAbsPath(csvPath, "CSV 路径")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	fi, err := os.Stat(csvPath)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "CSV 不可访问: "+err.Error())
		return
	}
	if !fi.Mode().IsRegular() {
		writeErr(w, http.StatusBadRequest, "CSV 路径必须是普通文件")
		return
	}
	var countries []string
	var asnList []int
	if kind == geo.KindASN {
		asnList, err = cleanASNs(req.ASNs, s.Cfg.Geo.ASNs)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		countries, err = geoCountries(req.Countries, s.Cfg.Geo.Countries)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	key := strings.ToLower(strings.TrimSpace(req.Key))
	if key != "" && len(countries)+len(asnList) != 1 {
		writeErr(w, http.StatusBadRequest, "一次构建多个目标时不能用单一 key（每个目标各自生成集合）")
		return
	}
	if key != "" && !validGeoKey(key) {
		writeErr(w, http.StatusBadRequest, "key 只允许小写字母数字、_ 与 -")
		return
	}

	reg := s.jobReg()
	if j, ok := reg.running(geoBuildJobKind); ok {
		writeErr(w, http.StatusConflict, "已有 GeoIP 构建在进行（"+j.ID+"），等它结束再来")
		return
	}

	actor := remoteActor(r)
	province := strings.TrimSpace(req.Province)
	city := strings.TrimSpace(req.City)
	if city != "" && kind != geo.KindCity {
		writeErr(w, http.StatusBadRequest, "按市筛选需要 City 库：把 kind 设为 city，并用 GeoLite2-City 数据文件")
		return
	}
	if province != "" && kind != geo.KindCity {
		writeErr(w, http.StatusBadRequest, "按省/州筛选需要 City 库（Country 库没有省字段）：把 kind 设为 city")
		return
	}
	if city != "" && province == "" {
		writeErr(w, http.StatusBadRequest, "选了城市就必须同时选省/州：同名城市可能跨省，不能只按城市名定位")
		return
	}
	if (province != "" || city != "") && len(countries) != 1 {
		writeErr(w, http.StatusBadRequest, "按省/市生成时一次只能选一个国家（每个层级各自一个集合键）")
		return
	}
	skipHeader := req.SkipHeader
	mode := s.Cfg.Geo.Mode

	job, jerr := s.launchGeoBuild(actor, csvPath, kind, countries, asnList, key, province, city, skipHeader, mode)
	if jerr != nil {
		writeErr(w, http.StatusConflict, jerr.Error())
		return
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok": true, "job": job, "kind": kind,
		"hint": "构建在后台执行；轮询 /api/v1/geo/build/status?id=" + job.ID,
	})
}

// launchGeoBuild 建任务并在后台跑一次生成；同一时刻只允许一个构建任务。
// 管理台"保存并生成集合"与本地 CSV 构建面板共用这一条路径，避免两套并发控制。
func (s *Server) launchGeoBuild(actor, csvPath, kind string, countries []string, asns []int,
	key, province, city string, skipHeader bool, mode string) (jobState, error) {
	reg := s.jobReg()
	if j, ok := reg.running(geoBuildJobKind); ok {
		return jobState{}, fmt.Errorf("已有 GeoIP 构建在进行（%s），等它结束再来", j.ID)
	}
	job := reg.create(geoBuildJobKind)
	go func() {
		s.intelMu.Lock()
		defer s.intelMu.Unlock()
		res, err := s.runGeoBuild(csvPath, kind, countries, asns, key, province, city, skipHeader, mode)
		if err != nil {
			s.Log.Append(audit.Entry{Actor: actor, Action: "geo.build", Target: csvPath, Result: "error",
				Detail: map[string]any{"kind": kind, "countries": countries, "asns": asns, "error": err.Error()}})
			reg.finish(job.ID, res, err)
			return
		}
		s.Log.Append(audit.Entry{Actor: actor, Action: "geo.build", Target: csvPath, Result: "ok",
			Detail: map[string]any{"kind": kind, "countries": countries, "asns": asns, "built": res.Built}})
		reg.finish(job.ID, res, nil)
	}()
	return *job, nil
}

func (s *Server) handleGeoBuildStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		recent := s.jobReg().listKind(geoBuildJobKind, 1)
		if len(recent) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"job": nil})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"job": recent[0]})
		return
	}
	j, ok := s.jobReg().get(id)
	if !ok || j.Kind != geoBuildJobKind {
		writeErr(w, http.StatusNotFound, "没有这个构建任务: "+id)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": j})
}

func (s *Server) runGeoBuild(csvPath, kind string, countries []string, asns []int,
	key, province, city string, skipHeader bool, mode string) (*geoBuildResult, error) {
	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		return nil, fmt.Errorf("读取状态库失败: %w", err)
	}
	if kind == "" {
		kind = geo.KindCountry
	}
	res := &geoBuildResult{CSVPath: csvPath}
	// 来源标签要跟实际库一致：在线下载的库也叫 geolite2-*.csv，
	// 写成"本地 CSV"会让人以为用的是自己准备的库。
	label := map[string]string{geo.KindCountry: "Country", geo.KindCity: "City", geo.KindASN: "ASN"}[kind]
	source := "本地 CSV (" + filepath.Base(csvPath) + ")"
	if strings.Contains(strings.ToLower(filepath.Base(csvPath)), "geolite2") {
		source = "MaxMind GeoLite2 " + label + "（本机 CSV）"
	}
	build := func(target string, fn func() ([]netip.Prefix, int, int, error), k string, params *store.GeoParams) {
		pref, matched, total, berr := fn()
		if berr != nil {
			res.Warnings = append(res.Warnings, target+"："+berr.Error())
			return
		}
		st.Geo[k] = store.GeoState{
			Key: k, Mode: mode, Source: source,
			BuiltAt: time.Now().UTC(), Entries: prefixStrings(pref), Params: params,
		}
		res.Built = append(res.Built, k)
		res.Countries = append(res.Countries, geoBuildCountry{
			Key: k, Country: target, MatchedRows: matched, TotalRows: total, Prefixes: len(pref),
		})
	}

	if kind == geo.KindASN {
		for _, asn := range asns {
			k := fmt.Sprintf("asn:%d", asn)
			if key != "" {
				k = key
			}
			target := fmt.Sprintf("ASN %d", asn)
			build(target, func() ([]netip.Prefix, int, int, error) {
				f, err := os.Open(csvPath)
				if err != nil {
					return nil, 0, 0, err
				}
				defer f.Close()
				return geo.BuildASN(f, geo.ASNOptions{ASN: asn, SkipHeader: skipHeader, MaxEntries: 500000})
			}, k, nil)
		}
	} else {
		for _, cc := range countries {
			// 键跟着选择走：国家 → cn；国家+省 → cn-jiangsu；国家+省+市 → cn-jiangsu-nanjing。
			// 不同粒度必然是不同键，不会互相覆盖。
			k := strings.ToLower(cc)
			if key != "" {
				k = key
			} else if province != "" || city != "" {
				derived, derr := geo.CollectionKey(cc, province, city)
				if derr != nil {
					res.Warnings = append(res.Warnings, cc+"："+derr.Error())
					continue
				}
				k = derived
			}
			params := &store.GeoParams{
				Country: strings.ToUpper(cc), Province: strings.TrimSpace(province), City: strings.TrimSpace(city),
			}
			target := cc
			if province != "" || city != "" {
				target = geo.CollectionLabel(cc, province, city)
			}
			build(target, func() ([]netip.Prefix, int, int, error) {
				f, err := os.Open(csvPath)
				if err != nil {
					return nil, 0, 0, err
				}
				defer f.Close()
				return geo.Build(f, geo.Options{
					Country: cc, Province: province, City: city,
					SkipHeader: skipHeader, MaxEntries: 500000,
				})
			}, k, params)
		}
	}
	if len(res.Built) == 0 {
		return res, fmt.Errorf("没有任何目标构建成功：%s", strings.Join(res.Warnings, "；"))
	}
	if err := st.Save(s.Paths.StatePath); err != nil {
		return res, fmt.Errorf("保存地理集合失败: %w", err)
	}
	res.Note = "集合已写入 state，防火墙规则要重新应用一次才真正生效"

	if kind == geo.KindASN {
		res.PolicyNote = fmt.Sprintf(
			"集合键是 asn:<号>：在 fw.json 的 deny_entries 或 allow_entries 里写 {\"asns\":[%d]}，再应用一次才会生效",
			firstASN(res.Built))
		return res, nil
	}

	// 回显"被策略引用了几条"：集合生成成功但策略里一条没引用时，界面要明说下一步。
	geoList, perr := s.policyGeoList()
	if perr != nil {
		res.Warnings = append(res.Warnings, "读取策略里的 geo 引用失败："+perr.Error())
		return res, nil
	}
	res.PolicyTotal = len(geoList)
	refs := make(map[string]bool, len(geoList))
	for _, e := range geoList {
		refs[strings.TrimSpace(e)] = true
	}
	res.PolicyRefs = map[string]int{}
	totalRefs := 0
	for _, k := range res.Built {
		n := 0
		for _, e := range st.Geo[k].Entries {
			if refs[e] {
				n++
			}
		}
		res.PolicyRefs[k] = n
		totalRefs += n
	}
	if totalRefs == 0 {
		res.PolicyNote = fmt.Sprintf("本次生成的集合还没被策略引用（策略 geo 共 %d 条）：在下方『geo 集合』里加入这些网段，或写进 fw.json 的 geo，再应用一次才会生效", res.PolicyTotal)
	}
	return res, nil
}

// firstASN 从 "asn:4134" 里取出数字，只用于提示文案。
func firstASN(keys []string) int {
	for _, k := range keys {
		if strings.HasPrefix(k, "asn:") {
			if n, err := strconv.Atoi(strings.TrimPrefix(k, "asn:")); err == nil {
				return n
			}
		}
	}
	return 0
}

// policyGeoList 返回当前生效策略（base + overlay）里的 geo 前缀，用于回显"被策略引用几条"。
func (s *Server) policyGeoList() ([]string, error) {
	raw, err := os.ReadFile(policy.BasePolicyPath(s.Paths.PolicyDir))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var spec policy.Spec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, err
	}
	ov, err := policy.LoadOverlay(s.overlayPath())
	if err != nil {
		return nil, err
	}
	return policy.ApplyOverlay(spec, ov).Geo, nil
}

// geoCountries 合并请求与配置里的国家代码，做 ISO-3166 alpha-2 级校验。
func geoCountries(req, configured []string) ([]string, error) {
	src := req
	if len(src) == 0 {
		src = configured
	}
	out := make([]string, 0, len(src))
	seen := map[string]bool{}
	for _, c := range src {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c == "" {
			continue
		}
		if len(c) != 2 || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' {
			return nil, fmt.Errorf("国家代码必须是两位字母（ISO-3166 alpha-2）：%q", c)
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("没有要构建的国家：填写 country，或在 config.json 的 geo.countries 里配置")
	}
	if len(out) > 50 {
		return nil, fmt.Errorf("一次最多构建 50 个国家（当前 %d）", len(out))
	}
	return out, nil
}

// cleanASNs 合并请求与配置里的 ASN，去重并做范围校验。
func cleanASNs(req, configured []int) ([]int, error) {
	src := req
	if len(src) == 0 {
		src = configured
	}
	out := make([]int, 0, len(src))
	seen := map[int]bool{}
	for _, n := range src {
		if n <= 0 || n > 4294967295 {
			return nil, fmt.Errorf("ASN 必须是 1..4294967295 的整数：%d", n)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("没有要构建的 ASN：填写 asn，或在 config.json 的 geo.asns 里配置")
	}
	if len(out) > 50 {
		return nil, fmt.Errorf("一次最多构建 50 个 ASN（当前 %d）", len(out))
	}
	return out, nil
}

// geoFileForKind 返回某类库当前应使用的数据文件。
// country 沿用旧逻辑（auto 优先托管库、local 用 config 路径）；city/asn 只认托管文件。
func (s *Server) geoFileForKind(kind string) string {
	if kind == "" || kind == geo.KindCountry {
		return s.geoFile()
	}
	return config.GeoLibraryFile(s.Paths.StateDir, kind)
}

func validGeoKey(k string) bool {
	if k == "" || len(k) > 64 {
		return false
	}
	for _, c := range k {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}
