package api

// MaxMind GeoLite2 接入：注册入口 + 用户回填凭据 + 一键下载并生成国家集合。
//
// 为什么不是"再加一条 intel feed"：GeoLite2 给的是压缩包里的 CIDR 表，
// 要按国家筛选后进 state.geo（供 fw 渲染），跟 IP 黑名单的管线不是一回事。
// 这里把它做成独立的一小块，但界面形态与情报源保持一致：去注册 → 粘 key → 当场验证。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/geo"
	"secops/internal/store"
)

type geoStatus struct {
	RegisterURL string `json:"register_url"`
	LicenseURL  string `json:"license_url"`
	Attribution string `json:"attribution"`
	Enabled     bool   `json:"enabled"`
	Source      string `json:"source"`
	// DownloadAllowed 表示当前开关/数据源组合下是否允许走 MaxMind 在线下载。
	DownloadAllowed bool   `json:"download_allowed"`
	HasKey          bool   `json:"has_key"`
	KeyHint         string `json:"key_hint"`
	AccountID       string `json:"account_id"`
	Edition         string `json:"edition"`
	// DataFile 是当前实际生效的库（auto 且已下载时优先在线产物）。
	DataFile    string `json:"data_file"`
	InstallPath string `json:"install_path"`
	// ManagedFile 是在线下载固定写入的位置；LocalFile 是 config 里的本地库（可能为空或不存在）。
	ManagedFile    string   `json:"managed_file"`
	ManagedPresent bool     `json:"managed_present"`
	ManagedSize    int64    `json:"managed_size"`
	LocalFile      string   `json:"local_file,omitempty"`
	Present        bool     `json:"present"`
	SizeBytes      int64    `json:"size_bytes"`
	ModifiedAt     string   `json:"modified_at"`
	Countries      []string `json:"countries"`
	Provinces      []string `json:"provinces"`
	Cities         []string `json:"cities"`
	ASNs           []int    `json:"asns"`
	Granularity    string   `json:"granularity"`
	Mode           string   `json:"mode"`
	BuiltKeys      []string `json:"built_keys"`
	// Built 是已生成集合的明细（前缀条数/生成时间/来源），界面据此显示"生成了多少条"。
	Built []geoBuiltKey `json:"built"`
	// Libraries 是 country/city/asn 三份库的安装状态（版本、条数）。
	Libraries []geoLibrary `json:"libraries"`
}

// geoLibrary 描述一份可安装的 GeoLite2 CSV 库。
type geoLibrary struct {
	Kind        string `json:"kind"`
	Edition     string `json:"edition"`
	File        string `json:"file"`
	Present     bool   `json:"present"`
	SizeBytes   int64  `json:"size_bytes"`
	BuildDate   string `json:"build_date,omitempty"`
	Blocks      int    `json:"blocks,omitempty"`
	InstalledAt string `json:"installed_at,omitempty"`
	// Note 说明该库能做什么（省/市只有 City 有，ASN 用于按自治域封禁/放行）。
	Note string `json:"note,omitempty"`
}

type geoBuiltKey struct {
	Key     string `json:"key"`
	Entries int    `json:"entries"`
	Source  string `json:"source"`
	BuiltAt string `json:"built_at"`
}

func (s *Server) geoStatusView() geoStatus {
	managed := config.GeoDataFile(s.Paths.StateDir)
	v := geoStatus{
		RegisterURL:     geo.RegisterURL,
		LicenseURL:      geo.LicenseURL,
		Attribution:     geo.Attribution,
		Enabled:         s.Cfg.GeoEnabled(),
		Source:          s.Cfg.Geo.Source,
		DownloadAllowed: s.Cfg.GeoEnabled() && s.Cfg.Geo.Source != "local",
		Edition:         geo.EditionFor(geo.KindCountry),
		DataFile:        s.geoFile(),
		InstallPath:     managed,
		ManagedFile:     managed,
		LocalFile:       s.Cfg.Geo.DataFile,
		Countries:       s.Cfg.Geo.Countries,
		Provinces:       s.Cfg.Geo.Provinces,
		Cities:          s.Cfg.Geo.Cities,
		ASNs:            s.Cfg.Geo.ASNs,
		Granularity:     s.Cfg.Geo.Granularity,
		Mode:            s.Cfg.Geo.Mode,
	}
	for _, lib := range []struct {
		kind, note string
	}{
		{geo.KindCountry, "按国家筛选，不含省/市字段"},
		{geo.KindCity, "含省/市字段：省/市粒度必须用这份库"},
		{geo.KindASN, "按自治域（ASN）封禁/放行，列格式与前两份不同"},
	} {
		file := config.GeoLibraryFile(s.Paths.StateDir, lib.kind)
		item := geoLibrary{
			Kind: lib.kind, Edition: geo.EditionFor(lib.kind),
			File: file, Note: lib.note,
		}
		if fi, err := os.Stat(file); err == nil && fi.Size() > 0 {
			item.Present = true
			item.SizeBytes = fi.Size()
		}
		if m, err := geo.LoadMeta(filepath.Dir(file), lib.kind); err == nil {
			item.BuildDate = m.BuildDate
			item.Blocks = m.Blocks
			if !m.InstalledAt.IsZero() {
				item.InstalledAt = m.InstalledAt.UTC().Format(time.RFC3339)
			}
		}
		v.Libraries = append(v.Libraries, item)
	}
	if m, err := config.LoadMaxMind(s.Paths.StateDir); err == nil {
		v.HasKey = m.LicenseKey != ""
		v.KeyHint = config.MaskKey(m.LicenseKey)
		v.AccountID = m.AccountID
		if m.Edition != "" {
			v.Edition = m.Edition
		}
	}
	// 在线下载固定写 managed；本地库是 config.geo.data_file，两者不能混为一个判断。
	if fi, err := os.Stat(managed); err == nil && fi.Size() > 0 {
		v.ManagedPresent = true
		v.ManagedSize = fi.Size()
	}
	if fi, err := os.Stat(v.DataFile); err == nil && fi.Size() > 0 {
		v.Present = true
		v.SizeBytes = fi.Size()
		v.ModifiedAt = fi.ModTime().Format(time.RFC3339)
	}
	if st, err := store.Load(s.Paths.StatePath); err == nil {
		for k := range st.Geo {
			v.BuiltKeys = append(v.BuiltKeys, k)
		}
		sort.Strings(v.BuiltKeys)
		for _, k := range v.BuiltKeys {
			g := st.Geo[k]
			v.Built = append(v.Built, geoBuiltKey{
				Key: k, Entries: len(g.Entries), Source: g.Source,
				BuiltAt: g.BuiltAt.UTC().Format(time.RFC3339),
			})
		}
	}
	if v.Countries == nil {
		v.Countries = []string{}
	}
	if v.Provinces == nil {
		v.Provinces = []string{}
	}
	if v.Cities == nil {
		v.Cities = []string{}
	}
	if v.ASNs == nil {
		v.ASNs = []int{}
	}
	return v
}

// geoFile 是"当前配置下实际使用的数据文件"，只用于展示与比对。
//
// source=maxmind 时只看本程序托管的那份；source=local 用 config 里指向的本地库；
// source=auto 时优先用已经下载好的托管库（否则会出现"下载成功但仍显示未装库"），
// 没有再回退到 config.geo.data_file（DB-IP City Lite 等）。
func (s *Server) geoFile() string {
	managed := config.GeoDataFile(s.Paths.StateDir)
	switch s.Cfg.Geo.Source {
	case "maxmind":
		return managed
	case "local":
		if s.Cfg.Geo.DataFile != "" {
			return s.Cfg.Geo.DataFile
		}
		return managed
	default: // auto
		if fi, err := os.Stat(managed); err == nil && fi.Size() > 0 {
			return managed
		}
		if s.Cfg.Geo.DataFile != "" {
			return s.Cfg.Geo.DataFile
		}
		return managed
	}
}

func (s *Server) handleGeoStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	writeJSON(w, http.StatusOK, s.geoStatusView())
}

type geoKeyReq struct {
	AccountID  string `json:"account_id"`
	LicenseKey string `json:"license_key"`
}

func (s *Server) handleGeoKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req geoKeyReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	req.AccountID = strings.TrimSpace(req.AccountID)
	req.LicenseKey = strings.TrimSpace(req.LicenseKey)
	if err := config.ValidateAuthKey(req.LicenseKey); err != nil {
		writeErr(w, http.StatusBadRequest, "License Key 不合法："+err.Error())
		return
	}
	if req.AccountID != "" {
		for _, c := range req.AccountID {
			if c < '0' || c > '9' {
				writeErr(w, http.StatusBadRequest, "Account ID 是纯数字（在你账号的 License Keys 页面能看到），可留空")
				return
			}
		}
	}
	cur, _ := config.LoadMaxMind(s.Paths.StateDir)
	cur.AccountID = req.AccountID
	cur.LicenseKey = req.LicenseKey
	if err := config.SaveMaxMind(s.Paths.StateDir, cur); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存凭据失败: "+err.Error())
		return
	}
	s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "geo.key.set", Target: "maxmind", Result: "ok",
		Detail: map[string]any{"key": config.MaskKey(req.LicenseKey), "account_id": req.AccountID}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.geoStatusView()})
}

type geoDownloadResp struct {
	OK         bool              `json:"ok"`
	Path       string            `json:"path"`
	SizeBytes  int64             `json:"size_bytes"`
	Blocks     int               `json:"blocks"`
	BuildDate  string            `json:"build_date"`
	Matches    map[string]int    `json:"matches"`
	Built      []string          `json:"built"`
	BuiltCount int               `json:"built_count"`
	Warnings   []string          `json:"warnings,omitempty"`
	Attrib     string            `json:"attribution"`
	Extra      map[string]string `json:"extra,omitempty"`
}

type geoDownloadReq struct {
	// Kind 是库类型：country（默认）|city|asn。
	Kind string `json:"kind"`
}

func (s *Server) handleGeoDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	if !s.Cfg.GeoEnabled() {
		writeErr(w, http.StatusBadRequest, "GeoIP 已在管理台关闭：先打开开关再下载")
		return
	}
	if s.Cfg.Geo.Source == "local" {
		writeErr(w, http.StatusBadRequest, "当前数据源是本地 CSV（geo.source=local），不允许在线下载；需要在线下载请把数据源改为 auto 或 maxmind")
		return
	}
	var req geoDownloadReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4<<10)).Decode(&req); err != nil {
		// 旧界面发空体/无 body：按 country 处理
		req.Kind = ""
	}
	kind, err := geo.NormalizeKind(req.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	m, err := config.LoadMaxMind(s.Paths.StateDir)
	if err != nil || m.LicenseKey == "" {
		writeErr(w, http.StatusBadRequest, "还没填 License Key：点“去注册”拿到 key 再回来")
		return
	}
	// 一次下载动辄几 MB，别让两个人同时点
	s.intelMu.Lock()
	defer s.intelMu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()

	edition := geo.EditionFor(kind)
	zipBytes, err := geo.Download(ctx, geo.Account{AccountID: m.AccountID, LicenseKey: m.LicenseKey}, edition)
	if err != nil {
		s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "geo.download", Target: "maxmind", Result: "error",
			Detail: map[string]any{"kind": kind, "error": err.Error()}})
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	csvBytes, blocks, buildDate, err := geo.ConvertZip(zipBytes, kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "下载成功但解析失败: "+err.Error())
		return
	}
	// 永远写到 secops 自己的位置，绝不覆盖用户配置里那份（可能是 DB-IP 的）
	installTo := config.GeoLibraryFile(s.Paths.StateDir, kind)
	path, err := geo.Install(filepath.Dir(installTo), kind, csvBytes)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "写入地理库失败: "+err.Error())
		return
	}

	resp := geoDownloadResp{OK: true, Path: path, Blocks: blocks, BuildDate: buildDate,
		Matches: map[string]int{}, Attrib: geo.Attribution}
	if fi, err := os.Stat(path); err == nil {
		resp.SizeBytes = fi.Size()
	}
	meta := geo.Meta{Kind: kind, Edition: edition, BuildDate: buildDate, Blocks: blocks,
		SizeBytes: resp.SizeBytes, InstalledAt: time.Now().UTC()}
	if err := geo.SaveMeta(filepath.Dir(installTo), meta); err != nil {
		resp.Warnings = append(resp.Warnings, "元数据写入失败（不影响库本身）："+err.Error())
	}
	if kind == geo.KindCountry && s.Cfg.Geo.DataFile != "" && s.Cfg.Geo.DataFile != installTo {
		// auto 模式下在线库已经优先；本地库保留但不影响本次结果，只做提示。
		resp.Warnings = append(resp.Warnings, "本地库 "+s.Cfg.Geo.DataFile+
			" 仍保留，但 auto 模式会优先使用本次下载的 "+installTo)
	}

	// 配置里已经点名要封哪些国家/ASN，就顺手把集合生成好；没点名只装库。
	buildTitle := "国家"
	kindLabel := map[string]string{geo.KindCountry: "Country", geo.KindCity: "City", geo.KindASN: "ASN"}[kind]
	sourceLabel := "MaxMind GeoLite2 " + kindLabel + " (" + buildDate + ")"
	switch {
	case kind == geo.KindASN && len(s.Cfg.Geo.ASNs) > 0:
		st, err := store.Load(s.Paths.StatePath)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "读取状态库失败: "+err.Error())
			return
		}
		for _, asn := range s.Cfg.Geo.ASNs {
			pref, _, _, berr := geo.BuildASN(strings.NewReader(string(csvBytes)), geo.ASNOptions{ASN: asn, MaxEntries: 500000})
			key := fmt.Sprintf("asn:%d", asn)
			if berr != nil {
				resp.Warnings = append(resp.Warnings, fmt.Sprintf("ASN %d：%v", asn, berr))
				continue
			}
			st.Geo[key] = store.GeoState{Key: key, Mode: s.Cfg.Geo.Mode,
				Source: sourceLabel, BuiltAt: time.Now().UTC(), Entries: prefixStrings(pref)}
			resp.Matches[key] = len(pref)
			resp.Built = append(resp.Built, key)
		}
		if err := st.Save(s.Paths.StatePath); err != nil {
			writeErr(w, http.StatusInternalServerError, "保存地理集合失败: "+err.Error())
			return
		}
		if len(resp.Built) > 0 {
			resp.Warnings = append(resp.Warnings, "集合已写入 state，规则要重新应用一次才真正生效")
		}
	case kind == geo.KindASN:
		resp.Warnings = append(resp.Warnings,
			"ASN 库已装好，但还没配置 ASN：在 geo.asns 里写上自治域号（或在策略条目里引用后按提示构建）")
	case len(s.Cfg.Geo.Countries) > 0:
		st, err := store.Load(s.Paths.StatePath)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "读取状态库失败: "+err.Error())
			return
		}
		for _, cc := range s.Cfg.Geo.Countries {
			key := strings.ToLower(cc)
			pref, _, _, berr := geo.Build(strings.NewReader(string(csvBytes)), geo.Options{
				Country: strings.ToUpper(cc), MaxEntries: 500000,
			})
			if berr != nil {
				resp.Warnings = append(resp.Warnings, cc+"："+berr.Error())
				continue
			}
			st.Geo[key] = store.GeoState{Key: key, Mode: s.Cfg.Geo.Mode,
				Source: sourceLabel, BuiltAt: time.Now().UTC(), Entries: prefixStrings(pref)}
			resp.Matches[cc] = len(pref)
			resp.Built = append(resp.Built, key)
		}
		if err := st.Save(s.Paths.StatePath); err != nil {
			writeErr(w, http.StatusInternalServerError, "保存地理集合失败: "+err.Error())
			return
		}
		if len(resp.Built) > 0 {
			resp.Warnings = append(resp.Warnings,
				"集合已写入 state，规则要重新应用一次才真正生效")
		}
	default:
		resp.Warnings = append(resp.Warnings,
			"还没选"+buildTitle+"：库已装好，在 GeoLite2 卡片的『国家』里勾选后点『保存并生成集合』（或写 config.json 的 geo.countries 再点一次下载）")
	}
	resp.BuiltCount = len(resp.Built)
	s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "geo.download", Target: "maxmind", Result: "ok",
		Detail: map[string]any{"kind": kind, "blocks": blocks, "build_date": buildDate, "built": resp.Built}})
	writeJSON(w, http.StatusOK, resp)
}

// prefixStrings 把前缀列表转成 state 里保存的文本形式。
func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}
