// geo_build.go：用本机 GeoIP CSV 构建国家集合（不联网）。
//
// 与在线下载共用同一份 state.Geo 结构与“重新应用后才真正生效”的语义；
// 解析大 CSV 可能几十秒，所以同样做成后台任务 + 状态轮询。

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/geo"
	"secops/internal/policy"
	"secops/internal/store"
)

const geoBuildJobKind = "geo.build"

type geoBuildReq struct {
	CSVPath    string   `json:"csv_path"`
	Countries  []string `json:"countries"`
	Province   string   `json:"province"`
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
	csvPath := strings.TrimSpace(req.CSVPath)
	if csvPath == "" {
		csvPath = s.geoFile()
	}
	csvPath, err := cleanAbsPath(csvPath, "CSV 路径")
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
	countries, err := geoCountries(req.Countries, s.Cfg.Geo.Countries)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	key := strings.ToLower(strings.TrimSpace(req.Key))
	if key != "" && len(countries) != 1 {
		writeErr(w, http.StatusBadRequest, "一次构建多个国家时不能用单一 key（每个国家各自生成集合）")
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
	skipHeader := req.SkipHeader
	mode := s.Cfg.Geo.Mode

	job, jerr := s.launchGeoBuild(actor, csvPath, countries, key, province, skipHeader, mode)
	if jerr != nil {
		writeErr(w, http.StatusConflict, jerr.Error())
		return
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok": true, "job": job,
		"hint": "构建在后台执行；轮询 /api/v1/geo/build/status?id=" + job.ID,
	})
}

// launchGeoBuild 建任务并在后台跑一次生成；同一时刻只允许一个构建任务。
// 管理台"保存并生成集合"与本地 CSV 构建面板共用这一条路径，避免两套并发控制。
func (s *Server) launchGeoBuild(actor, csvPath string, countries []string, key, province string,
	skipHeader bool, mode string) (jobState, error) {
	reg := s.jobReg()
	if j, ok := reg.running(geoBuildJobKind); ok {
		return jobState{}, fmt.Errorf("已有 GeoIP 构建在进行（%s），等它结束再来", j.ID)
	}
	job := reg.create(geoBuildJobKind)
	go func() {
		s.intelMu.Lock()
		defer s.intelMu.Unlock()
		res, err := s.runGeoBuild(csvPath, countries, key, province, skipHeader, mode)
		if err != nil {
			s.Log.Append(audit.Entry{Actor: actor, Action: "geo.build", Target: csvPath, Result: "error",
				Detail: map[string]any{"countries": countries, "error": err.Error()}})
			reg.finish(job.ID, res, err)
			return
		}
		s.Log.Append(audit.Entry{Actor: actor, Action: "geo.build", Target: csvPath, Result: "ok",
			Detail: map[string]any{"countries": countries, "built": res.Built}})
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

func (s *Server) runGeoBuild(csvPath string, countries []string, key, province string, skipHeader bool, mode string) (*geoBuildResult, error) {
	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		return nil, fmt.Errorf("读取状态库失败: %w", err)
	}
	res := &geoBuildResult{CSVPath: csvPath}
	for _, cc := range countries {
		f, err := os.Open(csvPath)
		if err != nil {
			return res, fmt.Errorf("打开 CSV 失败: %w", err)
		}
		pref, matched, total, berr := geo.Build(f, geo.Options{
			Country: cc, Province: province, SkipHeader: skipHeader, MaxEntries: 500000,
		})
		f.Close()
		if berr != nil {
			res.Warnings = append(res.Warnings, cc+"："+berr.Error())
			continue
		}
		k := strings.ToLower(cc)
		if key != "" {
			k = key
		}
		entries := make([]string, 0, len(pref))
		for _, p := range pref {
			entries = append(entries, p.String())
		}
		// 来源标签要跟实际库一致：在线下载的库也叫 geolite2-country.csv，
		// 写成"本地 CSV"会让人以为用的是自己准备的库。
		source := "本地 CSV (" + filepath.Base(csvPath) + ")"
		if strings.Contains(strings.ToLower(filepath.Base(csvPath)), "geolite2") {
			source = "MaxMind GeoLite2 Country（本机 CSV）"
		}
		st.Geo[k] = store.GeoState{
			Key: k, Mode: mode, Source: source,
			BuiltAt: time.Now().UTC(), Entries: entries,
		}
		res.Built = append(res.Built, k)
		res.Countries = append(res.Countries, geoBuildCountry{
			Key: k, Country: cc, MatchedRows: matched, TotalRows: total, Prefixes: len(pref),
		})
	}
	if len(res.Built) == 0 {
		return res, fmt.Errorf("没有任何国家构建成功：%s", strings.Join(res.Warnings, "；"))
	}
	if err := st.Save(s.Paths.StatePath); err != nil {
		return res, fmt.Errorf("保存地理集合失败: %w", err)
	}
	res.Note = "集合已写入 state，防火墙规则要重新应用一次才真正生效"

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
