// Package api 暴露本地管理 API（unix socket，不监听网络端口）。
//
// 安全模型：socket 只允许特定 uid（默认 root）连接；每个请求校验 SO_PEERCRED，
// 危险操作仍然要求"应用 + 限时确认"两段式，避免一次误点就把自己关在门外。
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"secops/internal/audit"
	"secops/internal/av"
	"secops/internal/config"
	"secops/internal/docker"
	"secops/internal/f2b"
	"secops/internal/fw"
	"secops/internal/policy"
	"secops/internal/rollback"
)

type connKey struct{}

// Server 是 API 服务。
type Server struct {
	Cfg   *config.Config
	Paths config.Paths
	Log   *audit.Log
	// intelMu 串行化情报源的"改 key / 拉一次"，避免并发请求白烧对方配额
	intelMu sync.Mutex
	// settingsMu 串行化运行期设置的读-改-写，避免两个浏览器同时保存时后写覆盖前写
	settingsMu sync.Mutex
	// f2bMu 串行化 fail2ban 模板增删改（f2b-templates.json 的读-改-写）
	f2bMu sync.Mutex
	// avRecMu 缓存"该走包管理器还是源码构建"的探测结果（apt-cache/dnf 查询不便宜）
	avRecMu  sync.Mutex
	avRec    av.InstallRecommendation
	avRecAt  time.Time
	avRecSet bool
	// jobs 是异步任务（手动扫描 / 本地构建）的进程内状态
	jobs     *jobRegistry
	jobsOnce sync.Once
	// alertTestMu / alertTestAt 限流「告警渠道连通测试」，避免连点刷对方 SMTP/群
	alertTestMu sync.Mutex
	alertTestAt map[string]time.Time
	// aiReadLog / aiDryRun 仅供测试注入（生产为 nil，走真实读文件与 fail2ban-regex）。
	aiReadLog func(string, int64) ([]byte, bool, error)
	aiDryRun  func(logPath, filterFile string) (f2b.DryRunResult, error)
	// geoCatMu / geoCat 缓存“已装库里有哪些国家/ASN”，避免每次打开页面都扫几十万行 CSV。
	geoCatMu sync.Mutex
	geoCat   map[string]geoCatalog
	// geoHierMu / geoHier 缓存 City 库的省/市层级（整库扫描一次，落盘后按签名复用）。
	geoHierMu sync.Mutex
	geoHier   *geoHierarchyIndex
}

// New 构造服务。
//
// 审计日志必须由调用方注入同一个句柄：daemon 启动时 loadBase 已经 Open 过
// audit.jsonl，这里再 Open 会得到第二个 seq/lastHash 独立的写入者，
// 两个句柄并发 Append 会写出重复/断裂的 seq，导致哈希链校验失败。
func New(cfg *config.Config, p config.Paths, lg *audit.Log) *Server {
	return &Server{Cfg: cfg, Paths: p, Log: lg}
}

// Serve 在 unix socket 上提供服务，并在启动时补做"重启导致倒计时丢失"的检查。
func (s *Server) Serve() error {
	if err := rollbackWatch(s.Paths, s.Cfg, s.Log); err != nil {
		return err
	}
	if err := os.Remove(s.Cfg.APISocket); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll("/run/secops", 0o755); err != nil {
		// /run 不可写时退回配置的 socket 路径父目录
		_ = os.MkdirAll(parentDir(s.Cfg.APISocket), 0o755)
	}
	ln, err := net.Listen("unix", s.Cfg.APISocket)
	if err != nil {
		return err
	}
	mode := s.Cfg.API.SocketMode
	if mode == "" {
		mode = "0660"
	}
	perm, err := strconv.ParseUint(mode, 8, 32)
	if err == nil {
		_ = os.Chmod(s.Cfg.APISocket, os.FileMode(perm))
	}
	// 若本机有 secops-web 专用用户，把 socket 的组给它：否则 0660 只有 root 连得上，
	// 前端会报 connect: permission denied（SO_PEERCRED 还没轮到就已经被内核拦了）。
	if u, err := user.Lookup("secops"); err == nil {
		if gid, err := strconv.Atoi(u.Gid); err == nil {
			_ = os.Chown(s.Cfg.APISocket, 0, gid)
		}
	}

	srv := &http.Server{
		Handler: s.handler(),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
	}
	go s.tick()
	return srv.Serve(ln)
}

func parentDir(p string) string {
	if i := strings.LastIndex(p, "/"); i > 0 {
		return p[:i]
	}
	return "/run"
}

// tick 每 500ms 检查一次"到点未确认"，实现无 systemd 依赖的自动回滚。
func (s *Server) tick() {
	for {
		time.Sleep(500 * time.Millisecond)
		if err := rollbackWatch(s.Paths, s.Cfg, s.Log); err != nil {
			fmt.Fprintf(os.Stderr, "自动回滚检查失败: %v\n", err)
		}
	}
}

func rollbackWatch(p config.Paths, cfg *config.Config, lg *audit.Log) error {
	rb := func(snapshotID, table string) error {
		// 复用 policy 包的回滚，保证审计一致
		return policy.Rollback(p, snapshotID, table, "auto-guard", "确认窗口超时，自动回滚", lg)
	}
	// 审计必须记真实表名：Web 测试/多环境会用独立表，写死默认表会误导排障。
	target := cfg.Firewall.Table
	if pend, ok, _ := rollback.ReadPending(p.PendingPath); ok && pend.Table != "" {
		target = pend.Table
	}
	did, reason, err := rollback.WatchOnce(p.PendingPath, rb)
	if err != nil {
		return err
	}
	if did {
		lg.Append(audit.Entry{Actor: "auto-guard", Action: "fw.rollback", Target: target,
			Result: "ok", Detail: map[string]any{"why": "confirm-timeout", "reason": reason}})
	}
	return nil
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/status", s.auth(s.handleStatus))
	mux.HandleFunc("/api/v1/config", s.auth(s.handleConfig))
	mux.HandleFunc("/api/v1/fw/plan", s.auth(s.handlePlan))
	mux.HandleFunc("/api/v1/fw/apply", s.auth(s.handleApply))
	mux.HandleFunc("/api/v1/fw/confirm", s.auth(s.handleConfirm))
	mux.HandleFunc("/api/v1/fw/rollback", s.auth(s.handleRollback))
	mux.HandleFunc("/api/v1/fw/policy", s.auth(s.handlePolicy))
	mux.HandleFunc("/api/v1/fw/policy/entries", s.auth(s.handlePolicyEntries))
	mux.HandleFunc("/api/v1/ip/lookup", s.auth(s.handleIPLookup))
	mux.HandleFunc("/api/v1/fw/policy/ports", s.auth(s.handlePolicyPorts))
	mux.HandleFunc("/api/v1/audit", s.auth(s.handleAuditQuery))
	mux.HandleFunc("/api/v1/audit/verify", s.auth(s.handleAuditVerify))
	mux.HandleFunc("/api/v1/audit/export", s.auth(s.handleAuditExport))
	mux.HandleFunc("/api/v1/suggestions", s.auth(s.handleSuggestions))
	mux.HandleFunc("/api/v1/suggestions/scan", s.auth(s.handleSuggestScan))
	mux.HandleFunc("/api/v1/suggestions/accept", s.auth(s.handleSuggestAccept))
	mux.HandleFunc("/api/v1/suggestions/dismiss", s.auth(s.handleSuggestDismiss))
mux.HandleFunc("/api/v1/suggestions/unblock", s.auth(s.handleSuggestUnblock))
	mux.HandleFunc("/api/v1/docker/networks", s.auth(s.handleDockerView))
	mux.HandleFunc("/api/v1/docker/prune", s.auth(s.handleDockerPrune))
	mux.HandleFunc("/api/v1/docker/attach", s.auth(s.handleDockerAttach))
	mux.HandleFunc("/api/v1/intel/feeds", s.auth(s.handleIntelFeeds))
	mux.HandleFunc("/api/v1/intel/key", s.auth(s.handleIntelKey))
	mux.HandleFunc("/api/v1/intel/sync", s.auth(s.handleIntelSync))
	mux.HandleFunc("/api/v1/intel/entries", s.auth(s.handleIntelEntries))
	mux.HandleFunc("/api/v1/intel/export", s.auth(s.handleIntelExport))
	mux.HandleFunc("/api/v1/geo/status", s.auth(s.handleGeoStatus))
	mux.HandleFunc("/api/v1/geo/settings", s.auth(s.handleGeoSettings))
	mux.HandleFunc("/api/v1/geo/key", s.auth(s.handleGeoKey))
	mux.HandleFunc("/api/v1/geo/download", s.auth(s.handleGeoDownload))
	mux.HandleFunc("/api/v1/geo/build", s.auth(s.handleGeoBuild))
	mux.HandleFunc("/api/v1/geo/build/status", s.auth(s.handleGeoBuildStatus))
	mux.HandleFunc("/api/v1/geo/collections", s.auth(s.handleGeoCollections))
	mux.HandleFunc("/api/v1/geo/hierarchy", s.auth(s.handleGeoHierarchy))
	mux.HandleFunc("/api/v1/av/status", s.auth(s.handleAVStatus))
	mux.HandleFunc("/api/v1/av/scan", s.auth(s.handleAVScan))
	mux.HandleFunc("/api/v1/av/scan/status", s.auth(s.handleAVScanStatus))
	mux.HandleFunc("/api/v1/av/install", s.auth(s.handleAVInstall))
	mux.HandleFunc("/api/v1/av/install/status", s.auth(s.handleAVInstallStatus))
	mux.HandleFunc("/api/v1/av/clamd/start", s.auth(s.handleAVClamdStart))
	mux.HandleFunc("/api/v1/av/lmd/update", s.auth(s.handleAVLMDUpdate))
	mux.HandleFunc("/api/v1/av/lmd/status", s.auth(s.handleAVLMDStatus))
	mux.HandleFunc("/api/v1/av/quarantine", s.auth(s.handleQuarantine))
	mux.HandleFunc("/api/v1/av/quarantine/restore", s.auth(s.handleQuarantineRestore))
	mux.HandleFunc("/api/v1/av/quarantine/purge", s.auth(s.handleQuarantinePurge))
	mux.HandleFunc("/api/v1/av/realtime", s.auth(s.handleAVRealtime))
	mux.HandleFunc("/api/v1/av/history", s.auth(s.handleAVHistory))
	mux.HandleFunc("/api/v1/f2b/status", s.auth(s.handleF2BStatus))
	mux.HandleFunc("/api/v1/f2b/jail", s.auth(s.handleF2BJail))
	mux.HandleFunc("/api/v1/f2b/templates", s.auth(s.handleF2BTemplates))
	mux.HandleFunc("/api/v1/f2b/unban", s.auth(s.handleF2BUnban))
	mux.HandleFunc("/api/v1/f2b/install", s.auth(s.handleF2BInstall))
	mux.HandleFunc("/api/v1/f2b/install/status", s.auth(s.handleF2BInstallStatus))
	mux.HandleFunc("/api/v1/scanwatch", s.auth(s.handleScanWatch))
	mux.HandleFunc("/api/v1/scanwatch/settings", s.auth(s.handleScanWatchSettings))
	mux.HandleFunc("/api/v1/scanwatch/ignore", s.auth(s.handleScanWatchIgnore))
	mux.HandleFunc("/api/v1/netwatch", s.auth(s.handleNetWatch))
	mux.HandleFunc("/api/v1/netwatch/settings", s.auth(s.handleNetWatchSettings))
	mux.HandleFunc("/api/v1/netwatch/ignore", s.auth(s.handleNetWatchIgnore))
	mux.HandleFunc("/api/v1/peers", s.auth(s.handlePeers))
	mux.HandleFunc("/api/v1/settings/scan", s.auth(s.handleScanSettings))
	mux.HandleFunc("/api/v1/settings/alert", s.auth(s.handleAlertSettings))
	mux.HandleFunc("/api/v1/settings/alert/test", s.auth(s.handleAlertTest))
	mux.HandleFunc("/api/v1/ai/settings", s.auth(s.handleAISettings))
	mux.HandleFunc("/api/v1/ai/test", s.auth(s.handleAITest))
	mux.HandleFunc("/api/v1/ai/drafts", s.auth(s.handleAIDrafts))
	mux.HandleFunc("/api/v1/ai/drafts/status", s.auth(s.handleAIDraftStatus))
	mux.HandleFunc("/api/v1/ai/drafts/approve", s.auth(s.handleAIDraftApprove))
	mux.HandleFunc("/api/v1/ai/drafts/promote", s.auth(s.handleAIDraftPromote))
	mux.HandleFunc("/api/v1/ai/drafts/confirm", s.auth(s.handleAIDraftConfirm))
	mux.HandleFunc("/api/v1/ai/preprocess", s.auth(s.handleAIPreprocess))
	mux.HandleFunc("/api/v1/ai/schedule", s.auth(s.handleAISchedule))
	mux.HandleFunc("/api/v1/reports", s.auth(s.handleReports))
	mux.HandleFunc("/api/v1/reports/plan", s.auth(s.handleReportPlan))
	mux.HandleFunc("/api/v1/reports/run", s.auth(s.handleReportRun))
	mux.HandleFunc("/api/v1/reports/archive", s.auth(s.handleReportArchive))
	mux.HandleFunc("/api/v1/auth/audit", s.auth(s.handleAuthAudit))
	return mux
}

// authAuditActions 是管理面允许写入的登录审计动作白名单。
// 管理面以非 root 运行、写不了 audit.jsonl，登录事件通过 unix socket 交给守护进程写链。
var authAuditActions = map[string]bool{
	"web.setup":         true,
	"web.login":         true,
	"web.logout":        true,
	"web.login_limited": true,
	"web.password":      true,
}

type authAuditReq struct {
	Action string         `json:"action"`
	User   string         `json:"user"`
	Result string         `json:"result"`
	IP     string         `json:"ip"`
	Detail map[string]any `json:"detail"`
}

func (s *Server) handleAuthAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req authAuditReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	if !authAuditActions[req.Action] {
		writeErr(w, http.StatusBadRequest, "不支持的登录审计动作")
		return
	}
	if req.Result != "ok" && req.Result != "error" {
		req.Result = "error"
	}
	detail := map[string]any{}
	for k, v := range req.Detail {
		detail[k] = v
	}
	if req.IP != "" {
		detail["ip"] = truncateStr(req.IP, 64)
	}
	entry := audit.Entry{
		Actor:  "web",
		Action: req.Action,
		Target: truncateStr(req.User, 64),
		Result: req.Result,
		Detail: detail,
	}
	if _, err := s.Log.Append(entry); err != nil {
		writeErr(w, http.StatusInternalServerError, "审计写入失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// auth 校验 SO_PEERCRED 的 uid 是否在允许列表内。
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, _ := r.Context().Value(connKey{}).(net.Conn)
		uid, ok := peerUID(conn)
		if !ok {
			writeErr(w, http.StatusForbidden, "无法获取对端身份")
			return
		}
		allowed := false
		for _, a := range s.Cfg.API.AllowUIDs {
			if a == uid {
				allowed = true
				break
			}
		}
		if !allowed {
			writeErr(w, http.StatusForbidden, fmt.Sprintf("uid %d 不在 api.allow_uids 中", uid))
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	st := map[string]any{
		"backend": fw.Probe(),
		"pending": nil,
		"now":     time.Now().UTC(),
		// 容器端口是"看得见却管不到"的重灾区：管理台据此把 0.0.0.0 发布端口标红
		"docker": docker.Detect(),
	}
	if p, ok, _ := rollback.ReadPending(s.Paths.PendingPath); ok {
		st["pending"] = p
	}
	if cs, err := fw.ReadCounters(s.Cfg.Firewall.Table); err == nil {
		st["counters"] = cs
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	// 只回显非敏感字段：绝不把 SMTP 密码、Auth-Key 吐给前端
	red := map[string]any{
		"root":        s.Cfg.Root,
		"table":       s.Cfg.Firewall.Table,
		"backend":     s.Cfg.Firewall.Backend,
		"confirm_sec": s.Cfg.Guard.ConfirmSeconds,
		"av_action":   s.Cfg.AV.Action,
		"scan_roots":  s.Cfg.AV.ScanRoots,
		"geo_mode":    s.Cfg.Geo.Mode,
		"feed_count":  len(s.Cfg.Intel.Feeds),
	}
	writeJSON(w, http.StatusOK, red)
}

type planReq struct {
	Policy       string                 `json:"policy_yaml"`
	Allow        []string               `json:"allow"`
	Deny         []string               `json:"deny"`
	Geo          []string               `json:"geo"`
	AllowEntries []policy.SourceEntry   `json:"allow_entries"`
	DenyEntries  []policy.SourceEntry   `json:"deny_entries"`
	AllowOnly    bool                   `json:"allow_only"`
	AllowPorts   []policy.PortAllowSpec `json:"allow_ports"`
	DenyPorts    []policy.PortDenySpec  `json:"deny_ports"`
	Docker       *policy.DockerSpec     `json:"docker"`
}

func (s *Server) decodePolicy(r *http.Request) (policy.Spec, error) {
	if strings.Contains(r.Header.Get("Content-Type"), "yaml") {
		return policy.Spec{}, fmt.Errorf("骨架阶段仅支持 JSON 策略（YAML 见 README 路线图）")
	}
	var req planReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4<<20)).Decode(&req); err != nil {
		return policy.Spec{}, fmt.Errorf("请求体解析失败: %w", err)
	}
	sp := policy.Spec{
		Table:        s.Cfg.Firewall.Table,
		Allow:        req.Allow,
		ManualDeny:   req.Deny,
		Geo:          req.Geo,
		AllowEntries: req.AllowEntries,
		DenyEntries:  req.DenyEntries,
		AllowOnly:    req.AllowOnly,
		AllowPorts:   req.AllowPorts,
		DenyPorts:    req.DenyPorts,
	}
	if req.Docker != nil {
		sp.Docker = *req.Docker
	}
	return sp, nil
}

func (s *Server) handlePlan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	spec, err := s.decodePolicy(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	idx, err := s.loadGeoIndex()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取地理集合失败: "+err.Error())
		return
	}
	c, err := policy.CompileWithGeo(spec, s.Cfg.Firewall.Table, idx)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	text, err := fw.Plan(c.RS)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"counts":            c.RS.Counts(),
		"allow_covers_deny": c.AllowCoversDeny,
		"deny_covers_allow": c.DenyCoversAllow,
		"blocking":          c.Blocking(),
		"warnings":          c.Warnings,
		"ruleset":           text,
	})
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	spec, err := s.decodePolicy(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	idx, err := s.loadGeoIndex()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取地理集合失败: "+err.Error())
		return
	}
	c, err := policy.CompileWithGeo(spec, s.Cfg.Firewall.Table, idx)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := policy.Apply(s.Cfg, s.Paths, c, "web", "api apply", false, s.Log)
	if err != nil {
		code := http.StatusInternalServerError
		if c.Blocking() {
			code = http.StatusConflict
		}
		writeJSON(w, code, map[string]any{"error": err.Error(), "conflicts": c.DenyCoversAllow})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type tokenReq struct {
	Token      string `json:"token"`
	SnapshotID string `json:"snapshot_id"`
}

func (s *Server) handleConfirm(w http.ResponseWriter, r *http.Request) {
	var req tokenReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	if err := policy.Confirm(s.Paths, req.Token, "web", s.Log); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"confirmed": true})
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	var req tokenReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	if err := policy.Rollback(s.Paths, req.SnapshotID, s.Cfg.Firewall.Table, "web", "api rollback", s.Log); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rolled_back": true})
}
