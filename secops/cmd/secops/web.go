package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/auth"
	"secops/internal/config"
	"secops/internal/rollback"
)

const (
	sessionCookieName = "secops_session"
	csrfHeaderName    = "X-CSRF-Token"
	maxAuthBody       = 4 << 10
)

// webServer 是管理面的运行时依赖集合。
type webServer struct {
	cfg      *config.Config
	static   string
	files    http.Handler
	proxy    *httputil.ReverseProxy
	users    *auth.Store
	sessions *auth.SessionManager
	limiter  *auth.Limiter
	audit    *auditClient

	bearerEnabled bool
	bearerToken   string
	cookieSecure  bool
}

// cmdWeb 启动管理面：静态页面 + 本地登录 + 反代 /api 到 unix socket。
//
// 安全边界：
//  1. 只监听回环（配置校验强制）；
//  2. 浏览器走用户名密码登录，服务端内存会话 + HttpOnly/SameSite=Strict Cookie，
//     所有非安全方法必须带与会话绑定的 CSRF 令牌；
//  3. Bearer 令牌默认关闭，仅作为脚本调用开关（web.bearer_enabled=true）保留；
//  4. 反代用的 unix 连接以本进程 uid 通过 SO_PEERCRED 鉴权，因此本进程 uid 必须在 api.allow_uids。
//
// 对外暴露必须再套一层 nginx/caddy + mTLS，不要把 8443 直接开放。
func cmdWeb(args []string) int {
	fs, cp, root := newFS("web")
	listen := fs.String("listen", "", "覆盖 web.listen")
	static := fs.String("static", "", "覆盖 web.static_dir")
	tokenFile := fs.String("token-file", "", "覆盖 web.token_file")
	usersFile := fs.String("users-file", "", "覆盖 web.users_file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// 注意：这里**不用** loadBase——它会建数据目录、打开审计日志，
	// 而 secops-web 是以 User=secops 的非 root 身份跑的，没权限碰 /var/lib/secops。
	// 管理面只需要：读配置、读账号库/可选令牌、连 unix socket。
	cfg, err := config.Load(*cp)
	if err != nil {
		return die(err)
	}
	if *root != "" {
		cfg.Rebase(*root)
	}
	if cfg.Root != config.DefaultRoot {
		cfg.Rebase(cfg.Root)
	}
	if err := cfg.Validate(); err != nil {
		return die(err)
	}
	if *listen == "" {
		*listen = cfg.Web.Listen
	}
	if *static == "" {
		*static = cfg.Web.StaticDir
	}
	if *tokenFile == "" {
		*tokenFile = cfg.Web.TokenFile
	}
	if *usersFile == "" {
		*usersFile = cfg.Web.UsersFile
	}

	// 账号文件自检：属主应跟随目录（正常由 systemd StateDirectory 建成 secops）。
	// root 启动时直接纠正；非 root 且属主不对时给出可执行命令后退出，
	// 不带着坏属主反复重启（unit 里另有 StartLimitBurst 兜底）。
	if note, err := auth.EnsureUsersFile(*usersFile, os.Geteuid(), os.Getegid(), os.Chown); err != nil {
		return die(fmt.Errorf("账号文件自检失败: %w", err))
	} else if note != "" {
		fmt.Fprintln(os.Stderr, note)
	}
	users, err := auth.OpenStore(*usersFile)
	if err != nil {
		return die(fmt.Errorf("读取账号文件失败: %w", err))
	}

	// Bearer 默认关闭：关闭时连令牌文件都不读，避免把"可选开关"变成启动硬依赖。
	var bearerToken string
	if cfg.Web.BearerEnabled {
		tokBytes, err := os.ReadFile(*tokenFile)
		if err != nil {
			return die(fmt.Errorf("已启用 Bearer 但读取令牌文件失败（先执行 secops token-init，或关闭 web.bearer_enabled）: %w", err))
		}
		bearerToken = strings.TrimSpace(string(tokBytes))
		if len(bearerToken) < 16 {
			return die(fmt.Errorf("令牌文件 %s 内容过短（至少 16 字符）", *tokenFile))
		}
	}

	if _, err := os.Stat(*static); err != nil {
		return die(fmt.Errorf("静态目录不可用 %s: %w", *static, err))
	}

	sock := cfg.APISocket
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = "http"
			req.URL.Host = "unix"
			// 浏览器的凭据不进入守护进程：守护进程只认 SO_PEERCRED。
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			req.Header.Del(csrfHeaderName)
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
			MaxIdleConns: 4,
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "后端不可达: "+err.Error(), http.StatusBadGateway)
		},
	}

	ttl := time.Duration(cfg.Web.SessionTTLMinutes) * time.Minute
	h := &webServer{
		cfg:           cfg,
		static:        *static,
		files:         http.FileServer(http.Dir(*static)),
		proxy:         proxy,
		users:         users,
		sessions:      auth.NewSessionManager(ttl),
		limiter:       auth.NewLimiter(5, 15*time.Minute),
		audit:         newAuditClient(sock),
		bearerEnabled: cfg.Web.BearerEnabled,
		bearerToken:   bearerToken,
		cookieSecure:  cfg.Web.CookieSecure,
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           h.securityHeaders(h.routes()),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// GeoLite2 在线下载在守护进程侧最长等 4 分钟；这里必须比它大，
		// 否则浏览器会在 60 秒被掐断，界面只看到"失败"而文件其实已落盘。
		WriteTimeout: 6 * time.Minute,
		IdleTimeout:  2 * time.Minute,
	}
	setup := "已完成"
	if !users.HasUsers() {
		setup = "未初始化，请打开 /setup 设置第一个账号"
	}
	fmt.Printf("secops web 监听 http://%s （静态 %s，反代 unix://%s）\n", *listen, *static, sock)
	fmt.Printf("登录认证: 用户名密码会话（%s），账号文件 %s\n", setup, *usersFile)
	if h.bearerEnabled {
		fmt.Printf("Bearer 令牌: 已启用（%s）\n", *tokenFile)
	} else {
		fmt.Printf("Bearer 令牌: 默认关闭（需要脚本调用时把 web.bearer_enabled 设为 true）\n")
	}
	if err := srv.ListenAndServe(); err != nil {
		return die(err)
	}
	return 0
}

func (h *webServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/login", h.handleLoginPage)
	mux.HandleFunc("/setup", h.handleSetupPage)

	// 认证接口由管理面自己处理，绝不反代到守护进程。
	mux.HandleFunc("/api/v1/auth/session", h.handleSession)
	mux.HandleFunc("/api/v1/auth/login", h.handleLogin)
	mux.HandleFunc("/api/v1/auth/setup", h.handleSetup)
	mux.HandleFunc("/api/v1/auth/logout", h.handleLogout)
	mux.HandleFunc("/api/v1/auth/password", h.handlePassword)
	mux.HandleFunc("/api/v1/auth/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "未知的认证接口"})
	})

	mux.HandleFunc("/api/", h.handleAPI)
	mux.HandleFunc("/", h.handleStatic)
	return mux
}

// securityHeaders 给管理面加一组与框架无关的基线响应头。
func (h *webServer) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}

// handleAPI 先做会话/Bearer 鉴权与 CSRF 校验，再反代到守护进程。
func (h *webServer) handleAPI(w http.ResponseWriter, r *http.Request) {
	sess, method, ok := h.authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "未登录或会话已过期"})
		return
	}
	if method == "session" && !isSafeMethod(r.Method) {
		got := r.Header.Get(csrfHeaderName)
		if subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRF)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "CSRF 校验失败，请刷新页面后重试"})
			return
		}
	}
	h.proxy.ServeHTTP(w, r)
}

func (h *webServer) handleStatic(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.authenticate(r); !ok {
		// 静态页本身不含数据，但统一跳登录页，避免出现"先看到界面再报 401"。
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	h.files.ServeHTTP(w, r)
}

// authenticate 返回会话（或 nil 表示 Bearer）与使用的认证方式。
func (h *webServer) authenticate(r *http.Request) (*auth.Session, string, bool) {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		if s, ok := h.sessions.Get(c.Value); ok {
			return s, "session", true
		}
	}
	if h.bearerEnabled && checkBearer(r, h.bearerToken) {
		return nil, "bearer", true
	}
	return nil, "", false
}

func isSafeMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

func checkBearer(r *http.Request, want string) bool {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), []byte(want)) == 1
}

// handleSession 返回当前登录状态与 CSRF 令牌，供前端启动时调用。
func (h *webServer) handleSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET"})
		return
	}
	resp := map[string]any{
		"authenticated":       false,
		"setup_required":      !h.users.HasUsers(),
		"bearer_enabled":      h.bearerEnabled,
		"session_ttl_minutes": h.cfg.Web.SessionTTLMinutes,
	}
	if s, ok := h.currentSession(r); ok {
		resp["authenticated"] = true
		resp["user"] = s.User
		resp["csrf_token"] = s.CSRF
		resp["expires_at"] = s.ExpiresAt.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *webServer) currentSession(r *http.Request) (*auth.Session, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil, false
	}
	return h.sessions.Get(c.Value)
}

func (h *webServer) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if !h.users.HasUsers() {
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, loginPageHTML)
}

func (h *webServer) handleSetupPage(w http.ResponseWriter, r *http.Request) {
	if h.users.HasUsers() {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, setupPageHTML)
}

type loginReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (h *webServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 POST"})
		return
	}
	if !h.users.HasUsers() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "管理台尚未初始化，请先设置第一个账号"})
		return
	}
	var req loginReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	ip := clientIP(r)
	if blocked, wait := h.limiter.Blocked(req.Username, ip); blocked {
		secs := int(wait.Seconds() + 0.5)
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		h.audit.send("web.login_limited", req.Username, "error", ip, map[string]any{"retry_after_seconds": secs})
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error": "登录失败次数过多，请稍后再试", "retry_after": secs,
		})
		return
	}
	if req.Username == "" || req.Password == "" {
		h.limiter.Fail(req.Username, ip)
		h.audit.send("web.login", req.Username, "error", ip, map[string]any{"reason": "empty-credentials"})
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "用户名或密码错误"})
		return
	}
	u, ok := h.users.Verify(req.Username, req.Password)
	if !ok {
		h.limiter.Fail(req.Username, ip)
		h.audit.send("web.login", req.Username, "error", ip, map[string]any{"reason": "bad-credentials"})
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "用户名或密码错误"})
		return
	}
	h.limiter.Reset(req.Username)
	sess, err := h.sessions.Create(u.Username, ip, truncate(r.UserAgent(), 200))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "创建会话失败"})
		return
	}
	h.setSessionCookie(w, sess)
	h.audit.send("web.login", u.Username, "ok", ip, nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "user": u.Username, "csrf_token": sess.CSRF,
		"expires_at": sess.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

func (h *webServer) handleSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 POST"})
		return
	}
	if h.users.HasUsers() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "管理台已初始化"})
		return
	}
	var req loginReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	u, err := h.users.CreateFirst(strings.TrimSpace(req.Username), req.Password)
	if err != nil {
		code := http.StatusBadRequest
		if err == auth.ErrAlreadyInitialized {
			code = http.StatusConflict
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	ip := clientIP(r)
	sess, err := h.sessions.Create(u.Username, ip, truncate(r.UserAgent(), 200))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "创建会话失败"})
		return
	}
	h.setSessionCookie(w, sess)
	h.audit.send("web.setup", u.Username, "ok", ip, nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "user": u.Username, "csrf_token": sess.CSRF,
		"expires_at": sess.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

func (h *webServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 POST"})
		return
	}
	if s, ok := h.currentSession(r); ok {
		got := r.Header.Get(csrfHeaderName)
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.CSRF)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "CSRF 校验失败"})
			return
		}
		h.sessions.Delete(s.ID)
		h.audit.send("web.logout", s.User, "ok", clientIP(r), nil)
	}
	h.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type passwordReq struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// handlePassword 修改当前登录用户的密码。
// 只接受会话认证（Bearer 无“当前用户”概念），并且和其它写接口一样必须带 CSRF 令牌。
func (h *webServer) handlePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 POST"})
		return
	}
	sess, ok := h.currentSession(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "未登录或会话已过期"})
		return
	}
	got := r.Header.Get(csrfHeaderName)
	if subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRF)) != 1 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "CSRF 校验失败，请刷新页面后重试"})
		return
	}
	var req passwordReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ip := clientIP(r)
	if err := h.users.ChangePassword(sess.User, req.CurrentPassword, req.NewPassword); err != nil {
		reason := "change-failed"
		if errors.Is(err, auth.ErrInvalidOldPassword) {
			reason = "bad-old-password"
		}
		h.audit.send("web.password", sess.User, "error", ip, map[string]any{"reason": reason})
		// 当前密码错误、新密码长度不合规都算输入问题；不把内部文件路径暴露给前端。
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	h.audit.send("web.password", sess.User, "ok", ip, nil)
	// 改密后踢掉同账号的其它会话，当前会话保留，避免改完立刻被登出。
	h.sessions.DeleteUser(sess.User, sess.ID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *webServer) setSessionCookie(w http.ResponseWriter, s *auth.Session) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.ID,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(h.sessions.TTL().Seconds()),
	})
}

func (h *webServer) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func decodeJSON(r *http.Request, dst any) error {
	if !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		return fmt.Errorf("请求体必须是 application/json")
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxAuthBody))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("请求体解析失败")
	}
	return nil
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// auditClient 把登录相关事件交给守护进程写哈希链审计。
//
// 管理面以非 root 运行、写不了 /var/lib/secops/audit.jsonl；这里复用已有的
// unix socket + SO_PEERCRED 通道，审计链仍然只有守护进程一个写入者。
type auditClient struct {
	client *http.Client
}

func newAuditClient(sock string) *auditClient {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		MaxIdleConns: 2,
	}
	return &auditClient{client: &http.Client{Transport: tr, Timeout: 3 * time.Second}}
}

func (c *auditClient) send(action, user, result, ip string, detail map[string]any) {
	payload := map[string]any{
		"action": action, "user": user, "result": result, "ip": ip, "detail": detail,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, "http://unix/api/v1/auth/audit", bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "登录审计写入失败（守护进程未启动？）: %v\n", err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		fmt.Fprintf(os.Stderr, "登录审计写入失败: HTTP %d\n", resp.StatusCode)
	}
}

// cmdTokenInit 生成管理令牌（0600），供 Bearer 脚本调用；Web 登录不再依赖它。
func cmdTokenInit(args []string) int {
	fs, cp, root := newFS("token-init")
	force := fs.Bool("force", false, "覆盖已存在的令牌")
	file := fs.String("file", "", "覆盖 web.token_file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	if *file == "" {
		*file = b.cfg.Web.TokenFile
	}
	if _, err := os.Stat(*file); err == nil && !*force {
		fmt.Printf("令牌文件已存在：%s（如需轮换请加 --force）\n", *file)
		return 0
	}
	tok := rollback.NewToken()
	if err := os.MkdirAll(dirOf(*file), 0o750); err != nil {
		return die(err)
	}
	if err := os.WriteFile(*file, []byte(tok+"\n"), 0o600); err != nil {
		return die(err)
	}
	// 若本机装了 secops-web（专用用户 secops），令牌要让它读得到：root:secops 0640。
	if u, err := user.Lookup("secops"); err == nil {
		if gid, err := strconv.Atoi(u.Gid); err == nil {
			if os.Chown(*file, 0, gid) == nil {
				_ = os.Chmod(*file, 0o640)
			}
		}
	}
	b.lg.Append(audit.Entry{Actor: "cli", Action: "web.token-init", Target: *file, Result: "ok"})
	fmt.Printf("已生成管理令牌（0600）：%s\n", *file)
	fmt.Println("注意：Bearer 默认关闭；需要脚本调用时在 config.json 里设 web.bearer_enabled=true。")
	return 0
}

func dirOf(p string) string {
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return "."
	}
	return p[:i]
}
