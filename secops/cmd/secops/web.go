package main

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/rollback"
)

// cmdWeb 启动管理面：静态页面 + 反代 /api 到 unix socket。
//
// 安全边界：
//  1. 只监听回环（配置校验强制）；
//  2. 每个请求都要带 Bearer 令牌（令牌文件 0600，常量时间比较）；
//  3. 反代用的 unix 连接以本进程 uid 通过 SO_PEERCRED 鉴权，因此本进程 uid 必须在 api.allow_uids。
//
// 对外暴露必须再套一层 nginx/caddy + mTLS，不要把 8443 直接开放。
func cmdWeb(args []string) int {
	fs, cp, root := newFS("web")
	listen := fs.String("listen", "", "覆盖 web.listen")
	static := fs.String("static", "", "覆盖 web.static_dir")
	tokenFile := fs.String("token-file", "", "覆盖 web.token_file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// 注意：这里**不用** loadBase——它会建数据目录、打开审计日志，
	// 而 secops-web 是以 User=secops 的非 root 身份跑的，没权限碰 /var/lib/secops。
	// 管理面只需要：读配置、读令牌、连 unix socket。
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
	tokBytes, err := os.ReadFile(*tokenFile)
	if err != nil {
		return die(fmt.Errorf("读取令牌文件失败（请先执行 secops token-init）: %w", err))
	}
	token := strings.TrimSpace(string(tokBytes))
	if len(token) < 16 {
		return die(fmt.Errorf("令牌文件 %s 内容过短（至少 16 字符）", *tokenFile))
	}

	if _, err := os.Stat(*static); err != nil {
		return die(fmt.Errorf("静态目录不可用 %s: %w", *static, err))
	}

	sock := cfg.APISocket
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = "http"
			req.URL.Host = "unix"
			// 不把浏览器的 Authorization 透传给守护进程（守护进程只认 SO_PEERCRED）
			req.Header.Del("Authorization")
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

	mux := http.NewServeMux()
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		if !checkToken(r, token) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="secops"`)
			http.Error(w, "未授权：请在页面顶部填入管理令牌", http.StatusUnauthorized)
			return
		}
		proxy.ServeHTTP(w, r)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	mux.Handle("/", http.FileServer(http.Dir(*static)))

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
	}
	// 审计链由守护进程统一写，管理面不碰 audit.jsonl（非 root 也写不了）
	fmt.Printf("secops web 监听 http://%s （静态 %s，反代 unix://%s）\n", *listen, *static, sock)
	if err := srv.ListenAndServe(); err != nil {
		return die(err)
	}
	return 0
}

func checkToken(r *http.Request, want string) bool {
	h := r.Header.Get("Authorization")
	got, ok := strings.CutPrefix(h, "Bearer ")
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), []byte(want)) == 1
}

// cmdTokenInit 生成管理令牌（0600），供 web 与本机运维使用。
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
	// 否则 systemd 下 secops-web 直接报"读取令牌文件失败"——这个坑不该由运维手工 chmod。
	if u, err := user.Lookup("secops"); err == nil {
		if gid, err := strconv.Atoi(u.Gid); err == nil {
			if os.Chown(*file, 0, gid) == nil {
				_ = os.Chmod(*file, 0o640)
			}
		}
	}
	b.lg.Append(audit.Entry{Actor: "cli", Action: "web.token-init", Target: *file, Result: "ok"})
	fmt.Printf("已生成管理令牌（0600）：%s\n", *file)
	fmt.Println("请勿把该令牌提交到版本库；轮换后旧页面会话立即失效。")
	return 0
}

func dirOf(p string) string {
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return "."
	}
	return p[:i]
}
