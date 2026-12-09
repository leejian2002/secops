package api

// 情报源管理：让用户在自己的管理台里注册第三方情报服务、把 key 填回来、当场验证一次。
//
// 为什么这块一定要有界面：AbuseIPDB 与 abuse.ch 都不是"装上就能用"的源，
// 它们要的是"你自己去注册、拿到属于你的 key"。让用户去 SSH 改 config.json，
// 结果是绝大多数人不会开这两个源——等于白做。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/intel"
	"secops/internal/store"
)

// remoteActor 让审计日志带上对端 uid：unix socket 上这是唯一可信的身份。
func remoteActor(r *http.Request) string {
	if conn, ok := r.Context().Value(connKey{}).(net.Conn); ok {
		if uid, ok := peerUID(conn); ok {
			return "web:uid=" + strconv.Itoa(uid)
		}
	}
	return "web"
}

type intelFeedView struct {
	Name               string     `json:"name"`
	URL                string     `json:"url"`
	License            string     `json:"license"`
	Enabled            bool       `json:"enabled"`
	HasKey             bool       `json:"has_key"`
	KeyHint            string     `json:"key_hint"`
	NeedsKey           bool       `json:"needs_key"`
	RegisterURL        string     `json:"register_url"`
	AuthHeader         string     `json:"auth_header"`
	MinIntervalMinutes int        `json:"min_interval_minutes"`
	Count              int        `json:"count"`
	UpdatedAt          *time.Time `json:"updated_at"`
	LastError          string     `json:"last_error"`
}

func (s *Server) intelFeedViews() []intelFeedView {
	st, _ := store.Load(s.Paths.StatePath)
	out := make([]intelFeedView, 0, len(s.Cfg.Intel.Feeds))
	for _, f := range s.Cfg.Intel.Feeds {
		v := intelFeedView{
			Name: f.Name, URL: f.URL, License: f.License,
			Enabled: f.Enabled, HasKey: f.AuthKey != "",
			KeyHint: config.MaskKey(f.AuthKey),
			// register_url 有值 = 这个源必须自备 key，界面上就该出现"去注册"
			NeedsKey:           f.RegisterURL != "",
			RegisterURL:        f.RegisterURL,
			AuthHeader:         f.AuthHeader,
			MinIntervalMinutes: f.MinIntervalMinutes,
		}
		if st != nil {
			if fs, ok := st.Feeds[f.Name]; ok {
				v.Count = fs.Count
				v.LastError = fs.LastError
				if !fs.UpdatedAt.IsZero() {
					t := fs.UpdatedAt
					v.UpdatedAt = &t
				}
			}
		}
		out = append(out, v)
	}
	return out
}

func (s *Server) handleIntelFeeds(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"feeds": s.intelFeedViews(),
		// 覆盖文件路径要露出来：出问题时运维得知道去哪删
		"runtime_path": config.RuntimeFeedsPath(s.Paths.StateDir),
	})
}

type intelKeyReq struct {
	Name    string `json:"name"`
	AuthKey string `json:"auth_key"`
	Enabled *bool  `json:"enabled"`
}

func (s *Server) findFeed(name string) *config.Feed {
	for i := range s.Cfg.Intel.Feeds {
		if s.Cfg.Intel.Feeds[i].Name == name {
			return &s.Cfg.Intel.Feeds[i]
		}
	}
	return nil
}

func (s *Server) handleIntelKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req intelKeyReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	f := s.findFeed(req.Name)
	if f == nil {
		writeErr(w, http.StatusNotFound, "没有这个情报源: "+req.Name)
		return
	}
	s.intelMu.Lock()
	defer s.intelMu.Unlock()

	rt, err := config.LoadRuntimeFeeds(s.Paths.StateDir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取覆盖文件失败: "+err.Error())
		return
	}
	cur := rt.Feeds[req.Name]
	if req.AuthKey != "" {
		if err := config.ValidateAuthKey(req.AuthKey); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		cur.AuthKey = req.AuthKey
		f.AuthKey = req.AuthKey
	}
	if req.Enabled != nil {
		v := *req.Enabled
		cur.Enabled = &v
		f.Enabled = v
	}
	// 填了 key 却没说什么状态：默认启用。否则用户会以为"保存成功但没生效"。
	if req.AuthKey != "" && req.Enabled == nil {
		v := true
		cur.Enabled = &v
		f.Enabled = true
	}
	rt.Feeds[req.Name] = cur
	if err := rt.Save(s.Paths.StateDir); err != nil {
		writeErr(w, http.StatusInternalServerError, "写入覆盖文件失败: "+err.Error())
		return
	}
	s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "intel.key.set", Target: req.Name, Result: "ok",
		Detail: map[string]any{"key": config.MaskKey(f.AuthKey), "enabled": f.Enabled}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "feed": s.intelFeedViews()[s.feedIndex(req.Name)]})
}

func (s *Server) feedIndex(name string) int {
	for i, f := range s.Cfg.Intel.Feeds {
		if f.Name == name {
			return i
		}
	}
	return 0
}

type intelSyncReq struct {
	Name string `json:"name"`
}

func (s *Server) handleIntelSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req intelSyncReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	f := s.findFeed(req.Name)
	if f == nil {
		writeErr(w, http.StatusNotFound, "没有这个情报源: "+req.Name)
		return
	}
	if !f.Enabled {
		writeErr(w, http.StatusBadRequest, "这个源还没启用，先把 key 填上再同步")
		return
	}
	if f.RegisterURL != "" && f.AuthKey == "" {
		writeErr(w, http.StatusBadRequest, "这个源需要 Auth-Key：先点“去注册”拿到 key，再粘回来")
		return
	}

	// 串行化：两个请求同时拉同一个源，会白白消耗对方的配额
	s.intelMu.Lock()
	defer s.intelMu.Unlock()

	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取情报状态失败: "+err.Error())
		return
	}
	var prev *store.FeedState
	if p, ok := st.Feeds[f.Name]; ok {
		// 上次失败就允许立刻重试（多半是 key 填错又改对了）
		if p.LastError == "" && !p.UpdatedAt.IsZero() {
			wait := time.Duration(f.MinIntervalMinutes)*time.Minute - time.Since(p.UpdatedAt)
			if wait > 0 {
				writeErr(w, http.StatusConflict, fmt.Sprintf(
					"距上次成功同步才 %s，这个源要求间隔 %d 分钟（保护对方配额）。等 %s 再来。",
					time.Since(p.UpdatedAt).Truncate(time.Second), f.MinIntervalMinutes, wait.Truncate(time.Second)))
				return
			}
		}
		prev = &p
	}

	opts := intel.Options{MinPrefixBits: s.Cfg.Intel.MinPrefixBits}
	for _, ip := range s.Cfg.Guard.RescueIPs {
		if a, e := netip.ParseAddr(ip); e == nil {
			opts.ExcludeAddrs = append(opts.ExcludeAddrs, a)
		}
	}
	newSt, res, syncErr := intel.Sync(context.Background(), *f, prev, opts, "")
	st.Feeds[f.Name] = newSt
	if err := st.Save(s.Paths.StatePath); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存情报状态失败: "+err.Error())
		return
	}
	if syncErr != nil {
		s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "intel.sync", Target: f.Name, Result: "error",
			Detail: map[string]any{"error": syncErr.Error()}})
		msg := syncErr.Error()
		if errors.Is(syncErr, context.DeadlineExceeded) {
			msg = "拉取超时（对方慢或网络不通）"
		}
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "intel.sync", Target: f.Name, Result: "ok",
		Detail: map[string]any{"kept": res.Kept, "added": res.Added, "removed": res.Removed, "anomalous": res.Anomalous}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

// ---- 本地恶意 IP：查看与导出 ----
//
// 只读，不改任何东西。数据来自 state.Feeds[].Entries（已经过清洗与聚合），
// 它们是 CIDR 而不是散 IP —— 10 万条 IP 聚合完通常只剩几万条前缀，
// nft 里存的就是这个，导出也照这个给，免得对不上。

type intelEntryRow struct {
	CIDR   string `json:"cidr"`
	Family string `json:"family"`
	Source string `json:"source"`
}

type intelSourceStat struct {
	Name      string     `json:"name"`
	Count     int        `json:"count"`
	V4        int        `json:"v4"`
	V6        int        `json:"v6"`
	License   string     `json:"license"`
	Enabled   bool       `json:"enabled"`
	UpdatedAt *time.Time `json:"updated_at"`
	LastError string     `json:"last_error"`
}

// collectEntries 按来源/族/关键字筛出条目；v4/v6 与返回条数同一口径，total 恒等于 v4+v6。
func (s *Server) collectEntries(source, family, q string) (rows []intelEntryRow, v4, v6 int) {
	st, err := store.Load(s.Paths.StatePath)
	if err != nil || st == nil {
		return nil, 0, 0
	}
	q = strings.ToLower(strings.TrimSpace(q))
	for _, f := range s.Cfg.Intel.Feeds {
		if source != "" && f.Name != source {
			continue
		}
		fs, ok := st.Feeds[f.Name]
		if !ok {
			continue
		}
		for _, e := range fs.Entries {
			e = strings.TrimSpace(e)
			if e == "" {
				continue
			}
			fam := "v4"
			if strings.Contains(e, ":") {
				fam = "v6"
			}
			if family != "" && fam != family {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(e), q) {
				continue
			}
			// 先过筛再计数：保证界面上的 total == v4 + v6
			if fam == "v4" {
				v4++
			} else {
				v6++
			}
			rows = append(rows, intelEntryRow{CIDR: e, Family: fam, Source: f.Name})
		}
	}
	return rows, v4, v6
}

func (s *Server) intelSourceStats() []intelSourceStat {
	st, _ := store.Load(s.Paths.StatePath)
	out := make([]intelSourceStat, 0, len(s.Cfg.Intel.Feeds))
	for _, f := range s.Cfg.Intel.Feeds {
		stat := intelSourceStat{Name: f.Name, License: f.License, Enabled: f.Enabled}
		if st != nil {
			if fs, ok := st.Feeds[f.Name]; ok {
				stat.Count = fs.Count
				stat.LastError = fs.LastError
				if !fs.UpdatedAt.IsZero() {
					t := fs.UpdatedAt
					stat.UpdatedAt = &t
				}
				for _, e := range fs.Entries {
					if strings.Contains(e, ":") {
						stat.V6++
					} else {
						stat.V4++
					}
				}
			}
		}
		out = append(out, stat)
	}
	return out
}

func (s *Server) handleIntelEntries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	q := r.URL.Query()
	rows, v4, v6 := s.collectEntries(q.Get("source"), q.Get("family"), q.Get("q"))

	limit := atoiDefault(q.Get("limit"), 200)
	if limit <= 0 {
		limit = 200
	}
	if limit > 2000 {
		limit = 2000
	}
	offset := atoiDefault(q.Get("offset"), 0)
	if offset < 0 {
		offset = 0
	}
	total := len(rows)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total":   total,
		"v4":      v4,
		"v6":      v6,
		"offset":  offset,
		"limit":   limit,
		"rows":    rows[offset:end],
		"sources": s.intelSourceStats(),
		"note":    "条目是聚合后的 CIDR（nft 里存的就是这个），不是原始散 IP",
	})
}

func atoiDefault(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

// handleIntelExport 导出全量（受来源/族筛选影响），CSV 或纯文本。
// 不写审计以外的任何状态：导出是读操作，别在别人的机器上留副本。
func (s *Server) handleIntelExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	q := r.URL.Query()
	format := strings.ToLower(q.Get("format"))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "txt" {
		writeErr(w, http.StatusBadRequest, "format 只支持 csv 或 txt")
		return
	}
	source, family := q.Get("source"), q.Get("family")
	rows, _, _ := s.collectEntries(source, family, q.Get("q"))
	const maxExport = 300000
	if len(rows) > maxExport {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf(
			"命中 %d 条，超过单次导出上限 %d；请按来源或 family 收窄", len(rows), maxExport))
		return
	}

	// 来源的许可与更新时间写进 CSV，避免导出的文件脱离上下文被当成"我们的数据"
	meta := map[string]intelSourceStat{}
	for _, st := range s.intelSourceStats() {
		meta[st.Name] = st
	}

	stamp := time.Now().UTC().Format("20060102-1504")
	var buf strings.Builder
	switch format {
	case "csv":
		buf.WriteString("# secops 本地恶意 IP 导出\n")
		buf.WriteString("# 生成时间: " + time.Now().UTC().Format(time.RFC3339) + "\n")
		buf.WriteString("# 说明: 第三方情报仅限本机自用，不随产品再分发；各源许可见 source_license 列\n")
		buf.WriteString("cidr,family,source,source_license,feed_updated_at\n")
		for _, row := range rows {
			m := meta[row.Source]
			upd := ""
			if m.UpdatedAt != nil {
				upd = m.UpdatedAt.Format(time.RFC3339)
			}
			buf.WriteString(csvLine(row.CIDR, row.Family, row.Source, m.License, upd))
		}
	default:
		buf.WriteString("# secops 本地恶意 IP 导出 " + time.Now().UTC().Format(time.RFC3339) + "\n")
		buf.WriteString("# 每行一个 CIDR；第三方情报仅限本机自用，不随产品再分发\n")
		for _, row := range rows {
			buf.WriteString(row.CIDR + "\n")
		}
	}
	name := "secops-malicious-ips-" + stamp + "." + format
	w.Header().Set("Content-Type", map[string]string{"csv": "text/csv; charset=utf-8", "txt": "text/plain; charset=utf-8"}[format])
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"\"")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(buf.String()))
	s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "intel.export", Target: source, Result: "ok",
		Detail: map[string]any{"format": format, "rows": len(rows), "family": family}})
}

// csvLine 只处理我们自己的字段（没有引号、没有换行），不做通用转义。
func csvLine(fields ...string) string {
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.ReplaceAll(f, "\n", " ")
		f = strings.ReplaceAll(f, "\r", " ")
		if strings.ContainsAny(f, ",\"") {
			f = "\"" + strings.ReplaceAll(f, "\"", "\"\"") + "\""
		}
		out = append(out, f)
	}
	return strings.Join(out, ",") + "\n"
}
