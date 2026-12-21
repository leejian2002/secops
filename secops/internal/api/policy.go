// policy.go：防火墙策略的黑白名单 / geo / 端口规则 / 完整 JSON 管理。
//
// 安全模型与其它写接口一致，并且额外守住三条：
//  1. 任何触碰内核的修改都走 policy.Apply（快照 → 应用 → 60s 待确认 → 超时回滚），
//     不存在"Web 直接改内核"的旁路；
//  2. Web 只允许操作 config.firewall.table，禁止借策略文件去建/删别的表；
//  3. 应用前把旧 fw.json 备份进快照，回滚时一并恢复，避免文件与内核长期漂移。

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/geo"
	"secops/internal/netutil"
	"secops/internal/policy"
	"secops/internal/rollback"
)

// httpError 让 handler 能区分"用户输入问题"和"服务端故障"。
type httpError struct {
	Code int
	Msg  string
}

func (e *httpError) Error() string { return e.Msg }

func httpErr(code int, format string, args ...any) error {
	return &httpError{Code: code, Msg: fmt.Sprintf(format, args...)}
}

func writePolicyErr(w http.ResponseWriter, err error) {
	var he *httpError
	if errors.As(err, &he) {
		writeErr(w, he.Code, he.Msg)
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}

// ---------- 读取 ----------

type policyView struct {
	Path           string            `json:"path"`
	OverlayPath    string            `json:"overlay_path"`
	Exists         bool              `json:"exists"`
	Base           string            `json:"base"`
	BaseSpec       policy.Spec       `json:"base_spec"`
	Effective      policy.Spec       `json:"effective"`
	Overlay        policy.Overlay    `json:"overlay"`
	ConfirmSeconds int               `json:"confirm_seconds"`
	Pending        *rollback.Pending `json:"pending,omitempty"`
	Counts         map[string]int    `json:"counts,omitempty"`
	Warnings       []string          `json:"warnings,omitempty"`
	Blocking       []string          `json:"blocking,omitempty"`
	CompileError   string            `json:"compile_error,omitempty"`
}

func (s *Server) defaultPolicyRaw() []byte {
	b, _ := json.MarshalIndent(map[string]any{
		"table":         s.Cfg.Firewall.Table,
		"allow":         []string{},
		"manual_deny":   []string{},
		"geo":           []string{},
		"geo_mode":      "deny-only",
		"allow_only":    false,
		"allow_entries": []any{},
		"deny_entries":  []any{},
		"allow_ports":   []any{},
		"deny_ports":    []any{},
		"docker": map[string]any{
			"enabled": false, "ifaces": []string{}, "egress_deny": true,
			"deny_forward_ports": false,
		},
	}, "", "  ")
	return append(b, '\n')
}

// loadGeoIndex 把状态库里的地理集合交给策略编译（条目引用国家/ASN 时必需）。
func (s *Server) loadGeoIndex() (policy.GeoIndex, error) {
	return policy.LoadGeoIndex(s.Paths.StatePath)
}

func (s *Server) buildPolicyView() policyView {
	p := policy.BasePolicyPath(s.Paths.PolicyDir)
	v := policyView{
		Path:           p,
		OverlayPath:    s.overlayPath(),
		ConfirmSeconds: s.Cfg.Guard.ConfirmSeconds,
	}
	raw, err := os.ReadFile(p)
	switch {
	case err == nil:
		v.Exists = true
	case os.IsNotExist(err):
		raw = s.defaultPolicyRaw()
		v.Warnings = append(v.Warnings, "策略文件还不存在：保存后才会创建 "+p)
	default:
		raw = s.defaultPolicyRaw()
		v.CompileError = "读取策略文件失败: " + err.Error()
	}
	// 用字符串回传原文：文件里就算有语法错误，也要让编辑器能拿到原文去修，
	// 而不是用一个无法序列化的 json.RawMessage 把整个 GET 响应弄坏。
	v.Base = string(raw)

	// 旧 allow/manual_deny 自动折算成条目：界面与编译都只有一条路径，
	// 用户不需要手工迁移；保存时再把新字段写回、旧字段清空。
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		v.CompileError = "策略文件不是合法 JSON: " + err.Error()
		return v
	}
	if doc == nil {
		doc = map[string]any{}
	}
	migrated, merr := migrateLegacyEntries(doc)
	if merr != nil {
		v.CompileError = "迁移旧 allow/manual_deny 失败: " + merr.Error()
		return v
	}
	if migrated > 0 {
		if nb, err := marshalPolicyDoc(doc); err == nil {
			raw = nb
			v.Base = string(raw)
		}
		v.Warnings = append(v.Warnings, fmt.Sprintf(
			"已把 %d 条旧 allow/manual_deny 自动折算成条目（保存后写入新字段并清空旧字段，行为不变）", migrated))
	}

	var base policy.Spec
	if err := json.Unmarshal(raw, &base); err != nil {
		v.CompileError = "策略文件不是合法 JSON: " + err.Error()
		return v
	}
	v.BaseSpec = base
	ov, err := policy.LoadOverlay(s.overlayPath())
	if err != nil {
		v.CompileError = "读取 overlay 失败: " + err.Error()
		return v
	}
	v.Overlay = ov
	eff := policy.ApplyOverlay(base, ov)
	if eff.Table == "" {
		eff.Table = s.Cfg.Firewall.Table
	}
	v.Effective = eff
	idx, err := s.loadGeoIndex()
	if err != nil {
		v.CompileError = "读取地理集合失败: " + err.Error()
		return v
	}
	comp, err := policy.CompileWithGeo(eff, s.Cfg.Firewall.Table, idx)
	if err != nil {
		v.CompileError = "编译失败: " + err.Error()
	} else {
		v.Counts = comp.RS.Counts()
		v.Warnings = append(v.Warnings, comp.Warnings...)
		for _, c := range comp.DenyCoversAllow {
			v.Blocking = append(v.Blocking, c.String())
		}
	}
	if p, ok, _ := rollback.ReadPending(s.Paths.PendingPath); ok {
		v.Pending = p
	}
	return v
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.buildPolicyView())
	case http.MethodPost:
		s.savePolicy(w, r)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET/POST")
	}
}

type policySaveReq struct {
	Policy json.RawMessage `json:"policy"`
	Apply  bool            `json:"apply"`
}

func (s *Server) savePolicy(w http.ResponseWriter, r *http.Request) {
	var req policySaveReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	if len(strings.TrimSpace(string(req.Policy))) == 0 {
		writeErr(w, http.StatusBadRequest, "缺少 policy")
		return
	}
	out, err := s.commitPolicy(req.Policy, req.Apply, remoteActor(r), "fw.policy.update", "")
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// commitPolicy 是"校验 →（可选）应用 → 备份旧文件 → 写新文件 → 审计"的唯一入口。
func (s *Server) commitPolicy(raw []byte, apply bool, actor, action, displayReason string) (map[string]any, error) {
	// 写盘前统一迁移：只保留新条目字段，旧 allow/manual_deny 清空，
	// 避免同一份数据两条路径都生效（“删了条目还在封”）。
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, httpErr(http.StatusBadRequest, "策略不是合法 JSON: %v", err)
	}
	if doc == nil {
		doc = map[string]any{}
	}
	if _, err := migrateLegacyEntries(doc); err != nil {
		return nil, httpErr(http.StatusBadRequest, "迁移旧 allow/manual_deny 失败: %v", err)
	}
	migratedRaw, err := marshalPolicyDoc(doc)
	if err != nil {
		return nil, err
	}
	raw = migratedRaw

	var spec policy.Spec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, httpErr(http.StatusBadRequest, "策略不是合法 JSON: %v", err)
	}
	if spec.Table != "" && spec.Table != s.Cfg.Firewall.Table {
		return nil, httpErr(http.StatusBadRequest,
			"Web 管理台只允许操作 firewall.table=%q（策略里写的是 %q）；改表名请用 CLI 并同步 config.json",
			s.Cfg.Firewall.Table, spec.Table)
	}
	idx, err := s.loadGeoIndex()
	if err != nil {
		return nil, httpErr(http.StatusInternalServerError, "读取地理集合失败: %v", err)
	}
	comp, err := policy.CompileWithGeo(spec, s.Cfg.Firewall.Table, idx)
	if err != nil {
		return nil, httpErr(http.StatusBadRequest, "策略校验失败: %v", err)
	}
	if comp.Blocking() {
		var lines []string
		for _, c := range comp.DenyCoversAllow {
			lines = append(lines, c.String())
		}
		return nil, httpErr(http.StatusConflict,
			"存在 %d 条『黑名单覆盖白名单』的阻断冲突，已拒绝（否则可能失联）：%s",
			len(comp.DenyCoversAllow), strings.Join(lines, "；"))
	}

	if !apply {
		if p, ok, _ := rollback.ReadPending(s.Paths.PendingPath); ok && time.Now().Before(p.Deadline) {
			return nil, httpErr(http.StatusConflict,
				"存在未确认的变更（截止 %s），先确认或回滚再保存", p.Deadline.Format(time.RFC3339))
		}
		if err := policy.WriteBasePolicy(s.Paths, raw); err != nil {
			return nil, httpErr(http.StatusInternalServerError, "写入策略文件失败: %v", err)
		}
		s.Log.Append(audit.Entry{
			Actor: actor, Action: action, Target: policy.BasePolicyName, Result: "ok",
			Detail: map[string]any{"applied": false, "table": s.Cfg.Firewall.Table, "counts": comp.RS.Counts()},
		})
		return map[string]any{
			"ok": true, "applied": false, "table": s.Cfg.Firewall.Table,
			"counts": comp.RS.Counts(), "warnings": comp.Warnings,
			"hint": "已只保存到 fw.json，内核规则未变；点“保存并应用”或 CLI fw apply 才会生效。",
		}, nil
	}

	reason := displayReason
	if reason == "" {
		reason = action
	}
	res, err := policy.Apply(s.Cfg, s.Paths, comp, actor, reason, false, s.Log)
	if err != nil {
		code := http.StatusInternalServerError
		msg := err.Error()
		if strings.Contains(msg, "未确认") || strings.Contains(msg, "冲突") || strings.Contains(msg, "拒绝应用") {
			code = http.StatusConflict
		}
		return nil, httpErr(code, "应用失败: %v", err)
	}
	if res.Pending != nil {
		// 先备份旧文件，再覆盖；任何一步失败都回滚内核，避免"内核新、文件旧"。
		if err := policy.BackupBasePolicy(s.Paths, res.Pending.SnapshotID); err != nil {
			_ = policy.Rollback(s.Paths, res.Pending.SnapshotID, s.Cfg.Firewall.Table, actor, "policy backup failed", s.Log)
			return nil, httpErr(http.StatusInternalServerError, "备份原策略失败，已回滚内核: %v", err)
		}
	}
	if err := policy.WriteBasePolicy(s.Paths, raw); err != nil {
		if res.Pending != nil {
			_ = policy.Rollback(s.Paths, res.Pending.SnapshotID, s.Cfg.Firewall.Table, actor, "policy write failed", s.Log)
		}
		return nil, httpErr(http.StatusInternalServerError, "写入策略文件失败，已回滚内核: %v", err)
	}

	detail := map[string]any{
		"applied": true, "table": s.Cfg.Firewall.Table, "counts": comp.RS.Counts(),
		"warnings": len(comp.Warnings),
	}
	if res.Pending != nil {
		detail["snapshot"] = res.Pending.SnapshotID
		detail["confirm_deadline"] = res.Pending.Deadline.Format(time.RFC3339)
	}
	s.Log.Append(audit.Entry{Actor: actor, Action: action, Target: policy.BasePolicyName, Result: "ok", Detail: detail})

	out := map[string]any{
		"ok": true, "applied": true, "table": s.Cfg.Firewall.Table,
		"pending": res.Pending, "counts": comp.RS.Counts(), "warnings": comp.Warnings,
		"confirm_seconds": s.Cfg.Guard.ConfirmSeconds,
	}
	if res.Pending != nil {
		out["rollback_hint"] = "到期未确认将自动回滚到应用前的内核规则，并把 fw.json 恢复到应用前的内容。"
		out["deadline"] = res.Pending.Deadline.UTC().Format(time.RFC3339)
	}
	return out, nil
}

// ---------- 黑白名单 / geo 条目 ----------

type policyEntriesReq struct {
	List   string   `json:"list"` // allow | deny | geo | allow_entries | deny_entries
	Add    []string `json:"add"`
	Remove []string `json:"remove"`
	// AddEntries / RemoveEntries 用于条目级来源条件（CIDR/国家/ASN）。
	AddEntries    []policy.SourceEntry `json:"add_entries"`
	RemoveEntries []policy.SourceEntry `json:"remove_entries"`
	Apply         *bool                `json:"apply"`
	// ScanType 是扫描类型（如"疑似扫描"/"端口扫描"），用于待确认变更的可读描述。
	ScanType string `json:"scan_type"`
}

func boolDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func (s *Server) handlePolicyEntries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req policyEntriesReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	var action string
	list := strings.ToLower(strings.TrimSpace(req.List))
	switch list {
	case "allow", "deny", "manual_deny", "allow_entries", "deny_entries":
		// 统一走条目结构：旧接口的 add/remove（纯 CIDR）也折算成条目，
		// 不再写旧 allow/manual_deny，保证“同一份数据只有一条路径”。
		target := "allow_entries"
		action = "fw.allow_entries.update"
		if list == "deny" || list == "manual_deny" || list == "deny_entries" {
			target = "deny_entries"
			action = "fw.deny_entries.update"
		}
		if len(req.AddEntries) == 0 && len(req.RemoveEntries) == 0 {
			req.AddEntries = cidrsToSourceEntries(req.Add)
			req.RemoveEntries = cidrsToSourceEntries(req.Remove)
		}
		s.handlePolicySourceEntries(w, r, target, req)
		return
	case "geo":
		action = "fw.geo.update"
	default:
		writeErr(w, http.StatusBadRequest, "list 只支持 allow|deny|geo|allow_entries|deny_entries")
		return
	}
	key := "geo"
	if len(req.Add) == 0 && len(req.Remove) == 0 {
		writeErr(w, http.StatusBadRequest, "add 与 remove 至少给一个")
		return
	}
	doc, err := s.loadPolicyDoc()
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	cur, err := docStrings(doc[key])
	if err != nil {
		writeErr(w, http.StatusBadRequest, key+" 不是字符串数组: "+err.Error())
		return
	}
	add, err := normalizeCIDRs(req.Add)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "要添加的条目不合法: "+err.Error())
		return
	}
	remove, err := normalizeCIDRs(req.Remove)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "要移除的条目不合法: "+err.Error())
		return
	}
	if len(add) == 0 && len(remove) == 0 {
		writeErr(w, http.StatusBadRequest, "没有有效的 IP/CIDR")
		return
	}
	next, added, removed, err := editStringList(cur, add, remove)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(next) > 20000 {
		writeErr(w, http.StatusBadRequest, "条目过多（>20000），请拆分维护")
		return
	}
	doc[key] = next
	raw, err := marshalPolicyDoc(doc)
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	out, err := s.commitPolicy(raw, boolDefault(req.Apply, true), remoteActor(r), action, "")
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	out["list"] = key
	out["entries"] = next
	out["added"] = added
	out["removed"] = removed
	writeJSON(w, http.StatusOK, out)
}

// handlePolicySourceEntries 维护 allow_entries / deny_entries：
// 一条条目可以同时写 CIDR、国家与 ASN，编译时才展开成 nft 集合。
func (s *Server) handlePolicySourceEntries(w http.ResponseWriter, r *http.Request, list string, req policyEntriesReq) {
	if len(req.AddEntries) == 0 && len(req.RemoveEntries) == 0 {
		writeErr(w, http.StatusBadRequest, "add_entries 与 remove_entries 至少给一个")
		return
	}
	doc, err := s.loadPolicyDoc()
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	if _, err := migrateLegacyEntries(doc); err != nil {
		writeErr(w, http.StatusBadRequest, "迁移旧 allow/manual_deny 失败: "+err.Error())
		return
	}
	cur, err := docSourceEntries(doc[list])
	if err != nil {
		writeErr(w, http.StatusBadRequest, list+" 结构不合法: "+err.Error())
		return
	}
	add, err := normalizeSourceEntries(req.AddEntries, list)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	remove, err := normalizeSourceEntries(req.RemoveEntries, list)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// 新增条目引用的国家/ASN 必须已经有集合：否则保存成功、应用到内核时才失败，
	// 用户会以为是“点了没反应”。这里按条目逐项报出到底缺哪一个。
	if len(add) > 0 {
		idx, ierr := s.loadGeoIndex()
		if ierr != nil {
			writeErr(w, http.StatusInternalServerError, "读取地理集合失败: "+ierr.Error())
			return
		}
		if verr := validateEntryCollections(add, idx); verr != nil {
			writeErr(w, http.StatusBadRequest, verr.Error())
			return
		}
	}
	next, added, removed, err := editSourceEntries(cur, add, remove)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	doc[list] = sourceEntriesDoc(next)
	raw, err := marshalPolicyDoc(doc)
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	action := "fw.allow_entries.update"
	if list == "deny_entries" {
		action = "fw.deny_entries.update"
	}
	// 待确认变更展示"疑似扫描 · 1.2.3.4"这类可读描述，而非仅动作名。
	displayReason := ""
	if req.ScanType != "" {
		ip := ""
		for _, e := range add {
			if len(e.CIDRs) > 0 {
				ip = e.CIDRs[0]
				break
			}
		}
		if ip != "" {
			displayReason = req.ScanType + " · " + ip
		} else {
			displayReason = req.ScanType
		}
	}
	out, err := s.commitPolicy(raw, boolDefault(req.Apply, true), remoteActor(r), action, displayReason)
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	out["list"] = list
	out["entries"] = next
	out["added"] = added
	out["removed"] = removed
	writeJSON(w, http.StatusOK, out)
}

// normalizeSourceEntries 校验并归一化条目；空条目直接拒绝（否则会静默不封）。
func normalizeSourceEntries(in []policy.SourceEntry, list string) ([]policy.SourceEntry, error) {
	out := make([]policy.SourceEntry, 0, len(in))
	for i, e := range in {
		if len(e.CIDRs) == 0 && len(e.Countries) == 0 && len(e.ASNs) == 0 {
			return nil, fmt.Errorf("%s[%d] 没有任何来源条件（cidrs/countries/asns 全空）", list, i+1)
		}
		cidrs, err := normalizeCIDRs(e.CIDRs)
		if err != nil {
			return nil, fmt.Errorf("%s[%d] cidrs 不合法: %v", list, i+1, err)
		}
		var countries []string
		seenCC := map[string]bool{}
		for _, raw := range e.Countries {
			ref := geo.NormalizeCollectionRef(raw)
			if ref == "" {
				continue
			}
			if !geo.ValidCollectionRef(strings.ToLower(ref)) {
				return nil, fmt.Errorf("%s[%d] 地理集合引用格式不对：%q（应为 CN / CN-jiangsu / CN-jiangsu-nanjing 这种层级键）", list, i+1, raw)
			}
			if !seenCC[ref] {
				seenCC[ref] = true
				countries = append(countries, ref)
			}
		}
		var asns []int
		seenASN := map[int]bool{}
		for _, n := range e.ASNs {
			if n <= 0 || n > 4294967295 {
				return nil, fmt.Errorf("%s[%d] ASN 必须是 1..4294967295 的整数：%d", list, i+1, n)
			}
			if !seenASN[n] {
				seenASN[n] = true
				asns = append(asns, n)
			}
		}
		if len(cidrs)+len(countries)+len(asns) > 200 {
			return nil, fmt.Errorf("%s[%d] 条件过多（>200），请拆成多条", list, i+1)
		}
		note, err := cleanNote(e.Note)
		if err != nil {
			return nil, fmt.Errorf("%s[%d] %v", list, i+1, err)
		}
		out = append(out, policy.SourceEntry{CIDRs: cidrs, Countries: countries, ASNs: asns, Note: note})
	}
	return out, nil
}

// validateEntryCollections 逐项检查新增条目引用的国家/ASN 是否已有集合。
// 缺集合时明确说“第几条、缺哪个、去哪里生成”，而不是把编译错误甩给用户。
func validateEntryCollections(in []policy.SourceEntry, idx policy.GeoIndex) error {
	for i, e := range in {
		for _, raw := range e.Countries {
			ref := strings.ToLower(geo.NormalizeCollectionRef(raw))
			if ref == "" {
				continue // 格式问题已由 normalizeSourceEntries 报过
			}
			if len(idx.Countries[ref]) == 0 {
				return fmt.Errorf("第 %d 条：%s 这一层级还没有集合——先在『地理与集合』卡片里按该层级生成（国家 / 国家+省 / 国家+省+市），再添加这条", i+1, geo.NormalizeCollectionRef(raw))
			}
		}
		for _, n := range e.ASNs {
			if len(idx.ASNs[n]) == 0 {
				return fmt.Errorf("第 %d 条：ASN %d 还没有集合——先在『地理与集合』卡片里生成 AS%d，再添加这条", i+1, n, n)
			}
		}
	}
	return nil
}

// sourceEntryKey 是条目的比较键：集合内部排序后拼接，顺序不同但内容相同视为同一条。
func sourceEntryKey(e policy.SourceEntry) string {
	cs := append([]string{}, e.CIDRs...)
	sort.Strings(cs)
	cc := append([]string{}, e.Countries...)
	sort.Strings(cc)
	as := append([]int{}, e.ASNs...)
	sort.Ints(as)
	parts := []string{strings.Join(cs, ","), strings.Join(cc, ",")}
	for _, n := range as {
		parts = append(parts, fmt.Sprintf("asn:%d", n))
	}
	return strings.Join(parts, "|")
}

func editSourceEntries(cur, add, remove []policy.SourceEntry) (next, added, removed []policy.SourceEntry, err error) {
	seen := map[string]bool{}
	for _, e := range cur {
		seen[sourceEntryKey(e)] = true
	}
	for _, e := range add {
		k := sourceEntryKey(e)
		if seen[k] {
			return nil, nil, nil, fmt.Errorf("条目已存在: %s", describeEntry(e))
		}
		seen[k] = true
		added = append(added, e)
	}
	wantRemove := map[string]bool{}
	for _, e := range remove {
		k := sourceEntryKey(e)
		if !seen[k] {
			return nil, nil, nil, fmt.Errorf("条目不存在: %s", describeEntry(e))
		}
		wantRemove[k] = true
		removed = append(removed, e)
	}
	next = make([]policy.SourceEntry, 0, len(cur)+len(added))
	for _, e := range cur {
		if wantRemove[sourceEntryKey(e)] {
			continue
		}
		next = append(next, e)
	}
	next = append(next, added...)
	return next, added, removed, nil
}

func describeEntry(e policy.SourceEntry) string {
	var parts []string
	if len(e.CIDRs) > 0 {
		parts = append(parts, strings.Join(e.CIDRs, ","))
	}
	if len(e.Countries) > 0 {
		parts = append(parts, "国家 "+strings.Join(e.Countries, ","))
	}
	if len(e.ASNs) > 0 {
		for _, n := range e.ASNs {
			parts = append(parts, fmt.Sprintf("ASN %d", n))
		}
	}
	return strings.Join(parts, " + ")
}

func docSourceEntries(v any) ([]policy.SourceEntry, error) {
	if v == nil {
		return nil, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("期望数组")
	}
	out := make([]policy.SourceEntry, 0, len(arr))
	for i, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("第 %d 项不是对象", i+1)
		}
		var e policy.SourceEntry
		if raw, ok := m["cidrs"]; ok && raw != nil {
			v, err := docStrings(raw)
			if err != nil {
				return nil, fmt.Errorf("第 %d 项 cidrs 不是字符串数组", i+1)
			}
			e.CIDRs = v
		}
		if raw, ok := m["countries"]; ok && raw != nil {
			v, err := docStrings(raw)
			if err != nil {
				return nil, fmt.Errorf("第 %d 项 countries 不是字符串数组", i+1)
			}
			e.Countries = v
		}
		if raw, ok := m["asns"]; ok && raw != nil {
			nums, ok := raw.([]any)
			if !ok {
				return nil, fmt.Errorf("第 %d 项 asns 不是数组", i+1)
			}
			for _, x := range nums {
				f, ok := x.(float64)
				if !ok || f <= 0 || f != float64(int(f)) {
					return nil, fmt.Errorf("第 %d 项 asns 含非整数", i+1)
				}
				e.ASNs = append(e.ASNs, int(f))
			}
		}
		if raw, ok := m["note"].(string); ok {
			e.Note = raw
		}
		out = append(out, e)
	}
	return out, nil
}

func sourceEntriesDoc(in []policy.SourceEntry) []any {
	out := make([]any, 0, len(in))
	for _, e := range in {
		m := map[string]any{}
		if len(e.CIDRs) > 0 {
			m["cidrs"] = e.CIDRs
		}
		if len(e.Countries) > 0 {
			m["countries"] = e.Countries
		}
		if len(e.ASNs) > 0 {
			m["asns"] = e.ASNs
		}
		if e.Note != "" {
			m["note"] = e.Note
		}
		out = append(out, m)
	}
	return out
}

// migrateLegacyEntries 把旧 allow / manual_deny 里的 CIDR 折算成条目，并清空旧字段。
// 返回迁移条数。已经是条目格式的配置不会重复迁移（同 CIDR 会跳过）。
func migrateLegacyEntries(doc map[string]any) (int, error) {
	migrated := 0
	for _, pair := range []struct{ legacy, entries, label string }{
		{"allow", "allow_entries", "旧 allow"},
		{"manual_deny", "deny_entries", "旧 manual_deny"},
	} {
		legacy, err := docStrings(doc[pair.legacy])
		if err != nil {
			return migrated, fmt.Errorf("%s 不是字符串数组: %w", pair.legacy, err)
		}
		cur, err := docSourceEntries(doc[pair.entries])
		if err != nil {
			return migrated, fmt.Errorf("%s 结构不合法: %w", pair.entries, err)
		}
		if len(legacy) > 0 {
			existing := map[string]bool{}
			for _, e := range cur {
				for _, c := range e.CIDRs {
					existing[c] = true
				}
			}
			for _, raw := range legacy {
				cidrs, err := normalizeCIDRs([]string{raw})
				if err != nil || len(cidrs) == 0 {
					return migrated, fmt.Errorf("%s 里有非法地址 %q", pair.legacy, raw)
				}
				if existing[cidrs[0]] {
					continue
				}
				existing[cidrs[0]] = true
				cur = append(cur, policy.SourceEntry{CIDRs: cidrs, Note: pair.label + " 自动迁移"})
				migrated++
			}
			doc[pair.entries] = sourceEntriesDoc(cur)
		}
		// 旧字段统一置空：保存后只写新字段，避免两条路径同时生效。
		doc[pair.legacy] = []any{}
	}
	return migrated, nil
}

// cidrsToSourceEntries 把旧接口的纯 CIDR 增加/移除折算成条目。
func cidrsToSourceEntries(in []string) []policy.SourceEntry {
	out := make([]policy.SourceEntry, 0, len(in))
	for _, raw := range in {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		out = append(out, policy.SourceEntry{CIDRs: []string{strings.TrimSpace(raw)}})
	}
	return out
}

func (s *Server) loadPolicyDoc() (map[string]any, error) {
	b, err := os.ReadFile(policy.BasePolicyPath(s.Paths.PolicyDir))
	if os.IsNotExist(err) {
		b = s.defaultPolicyRaw()
	} else if err != nil {
		return nil, httpErr(http.StatusInternalServerError, "读取策略文件失败: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, httpErr(http.StatusBadRequest, "策略文件不是合法 JSON: %v", err)
	}
	if doc == nil {
		doc = map[string]any{}
	}
	return doc, nil
}

func marshalPolicyDoc(doc map[string]any) ([]byte, error) {
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, httpErr(http.StatusInternalServerError, "序列化策略失败: %v", err)
	}
	return append(b, '\n'), nil
}

func docStrings(v any) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("期望数组")
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		s, ok := x.(string)
		if !ok {
			return nil, fmt.Errorf("包含非字符串元素")
		}
		out = append(out, s)
	}
	return out, nil
}

func normalizeCIDRs(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		p, err := netutil.Parse(raw)
		if err != nil {
			return nil, err
		}
		s := p.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

// editStringList 按规范化后的 CIDR 做增删；重复添加 / 移除不存在都会明确报错。
func editStringList(cur, add, remove []string) (next, added, removed []string, err error) {
	seen := map[string]bool{}
	for _, x := range cur {
		p, e := netutil.Parse(x)
		if e != nil {
			return nil, nil, nil, fmt.Errorf("现有条目不合法 %q: %v", x, e)
		}
		seen[p.String()] = true
	}
	for _, x := range add {
		if seen[x] {
			return nil, nil, nil, fmt.Errorf("条目已存在: %s", x)
		}
		seen[x] = true
		added = append(added, x)
	}
	wantRemove := map[string]bool{}
	for _, x := range remove {
		if !seen[x] {
			return nil, nil, nil, fmt.Errorf("条目不存在: %s", x)
		}
		wantRemove[x] = true
		removed = append(removed, x)
	}
	next = make([]string, 0, len(cur)+len(added))
	for _, x := range cur {
		p, e := netutil.Parse(x)
		if e != nil {
			return nil, nil, nil, fmt.Errorf("现有条目不合法 %q: %v", x, e)
		}
		if wantRemove[p.String()] {
			continue
		}
		next = append(next, x)
	}
	next = append(next, added...)
	return next, added, removed, nil
}

// ---------- 端口规则 ----------

type policyPortInput struct {
	Port  int      `json:"port"`
	Proto string   `json:"proto"`
	CIDRs []string `json:"cidrs,omitempty"`
	Note  string   `json:"note,omitempty"`
}

type policyPortsReq struct {
	Kind   string            `json:"kind"` // allow_ports | deny_ports
	Add    []policyPortInput `json:"add"`
	Remove []policyPortInput `json:"remove"`
	Apply  *bool             `json:"apply"`
}

func (s *Server) handlePolicyPorts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req policyPortsReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != "allow_ports" && kind != "deny_ports" {
		writeErr(w, http.StatusBadRequest, "kind 只支持 allow_ports|deny_ports")
		return
	}
	if len(req.Add) == 0 && len(req.Remove) == 0 {
		writeErr(w, http.StatusBadRequest, "add 与 remove 至少给一个")
		return
	}
	doc, err := s.loadPolicyDoc()
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	cur, err := docPorts(doc[kind])
	if err != nil {
		writeErr(w, http.StatusBadRequest, kind+" 结构不合法: "+err.Error())
		return
	}
	add, err := normalizePortInputs(req.Add, kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	remove, err := normalizePortInputs(req.Remove, kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(add) == 0 && len(remove) == 0 {
		writeErr(w, http.StatusBadRequest, "没有有效的端口规则")
		return
	}
	next, added, removed, err := editPorts(cur, add, remove, kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	doc[kind] = portDocList(next, kind)
	raw, err := marshalPolicyDoc(doc)
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	out, err := s.commitPolicy(raw, boolDefault(req.Apply, true), remoteActor(r), "fw.port.update", "")
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	out["kind"] = kind
	out["added"] = added
	out["removed"] = removed
	out["entries"] = next
	writeJSON(w, http.StatusOK, out)
}

func normalizePortInputs(in []policyPortInput, kind string) ([]policyPortInput, error) {
	out := make([]policyPortInput, 0, len(in))
	for i, p := range in {
		if p.Port < 1 || p.Port > 65535 {
			return nil, fmt.Errorf("%s[%d] 端口必须在 1..65535", kind, i+1)
		}
		proto := strings.ToLower(strings.TrimSpace(p.Proto))
		if proto == "" {
			proto = "tcp"
		}
		if proto != "tcp" && proto != "udp" {
			return nil, fmt.Errorf("%s[%d] 协议只支持 tcp|udp", kind, i+1)
		}
		note, err := cleanNote(p.Note)
		if err != nil {
			return nil, fmt.Errorf("%s[%d] %v", kind, i+1, err)
		}
		if kind == "deny_ports" && len(p.CIDRs) > 0 {
			return nil, fmt.Errorf("%s[%d] deny_ports 不支持 cidrs（按目的端口封禁）", kind, i+1)
		}
		cidrs, err := normalizeCIDRs(p.CIDRs)
		if err != nil {
			return nil, fmt.Errorf("%s[%d] cidrs 不合法: %v", kind, i+1, err)
		}
		out = append(out, policyPortInput{Port: p.Port, Proto: proto, CIDRs: cidrs, Note: note})
	}
	return out, nil
}

func cleanNote(note string) (string, error) {
	note = strings.TrimSpace(note)
	if len(note) > 200 {
		return "", fmt.Errorf("备注过长（>200）")
	}
	if strings.ContainsAny(note, "\r\n\x00") {
		return "", fmt.Errorf("备注含换行或空字节")
	}
	return note, nil
}

func docPorts(v any) ([]policyPortInput, error) {
	if v == nil {
		return nil, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("期望数组")
	}
	out := make([]policyPortInput, 0, len(arr))
	for i, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("第 %d 项不是对象", i+1)
		}
		port, _ := m["port"].(float64)
		proto, _ := m["proto"].(string)
		note, _ := m["note"].(string)
		var cidrs []string
		if raw, ok := m["cidrs"]; ok {
			cidrs, _ = docStrings(raw)
		}
		out = append(out, policyPortInput{Port: int(port), Proto: proto, CIDRs: cidrs, Note: note})
	}
	return out, nil
}

func portDocList(in []policyPortInput, kind string) []any {
	out := make([]any, 0, len(in))
	for _, p := range in {
		m := map[string]any{"port": p.Port, "proto": p.Proto}
		if p.Note != "" {
			m["note"] = p.Note
		}
		if kind == "allow_ports" && len(p.CIDRs) > 0 {
			m["cidrs"] = p.CIDRs
		}
		out = append(out, m)
	}
	return out
}

func portKeyEqual(a, b policyPortInput) bool {
	if a.Port != b.Port {
		return false
	}
	pa, pb := strings.ToLower(a.Proto), strings.ToLower(b.Proto)
	if pa == "" {
		pa = "tcp"
	}
	if pb == "" {
		pb = "tcp"
	}
	return pa == pb
}

// portExact 用于"添加时判重"：同端口同协议同来源才算重复。
func portExact(a, b policyPortInput, kind string) bool {
	if !portKeyEqual(a, b) {
		return false
	}
	if kind == "allow_ports" {
		return sameStringSet(a.CIDRs, b.CIDRs)
	}
	return true
}

// portMatches 用于"移除时匹配"：allow 必须端口/协议/来源都一致，
// 避免在表格里删一条规则时误删同端口的其它来源规则。
func portMatches(a, b policyPortInput, kind string) bool {
	if !portKeyEqual(a, b) {
		return false
	}
	if kind == "allow_ports" {
		return sameStringSet(a.CIDRs, b.CIDRs)
	}
	return true
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	aa := append([]string{}, a...)
	bb := append([]string{}, b...)
	sort.Strings(aa)
	sort.Strings(bb)
	for i := range aa {
		if aa[i] != bb[i] {
			return false
		}
	}
	return true
}

func editPorts(cur, add, remove []policyPortInput, kind string) (next, added, removed []policyPortInput, err error) {
	for _, p := range add {
		for _, c := range cur {
			if portExact(c, p, kind) {
				return nil, nil, nil, fmt.Errorf("端口规则已存在: %d/%s", p.Port, p.Proto)
			}
		}
		for _, c := range added {
			if portExact(c, p, kind) {
				return nil, nil, nil, fmt.Errorf("请求里重复添加端口规则: %d/%s", p.Port, p.Proto)
			}
		}
		added = append(added, p)
	}
	for _, p := range remove {
		found := false
		for _, c := range cur {
			if portMatches(c, p, kind) {
				found = true
				break
			}
		}
		if !found {
			return nil, nil, nil, fmt.Errorf("端口规则不存在: %d/%s", p.Port, p.Proto)
		}
		removed = append(removed, p)
	}
	next = make([]policyPortInput, 0, len(cur)+len(added))
	for _, c := range cur {
		drop := false
		for _, r := range remove {
			if portMatches(c, r, kind) {
				drop = true
				break
			}
		}
		if !drop {
			next = append(next, c)
		}
	}
	next = append(next, added...)
	return next, added, removed, nil
}
