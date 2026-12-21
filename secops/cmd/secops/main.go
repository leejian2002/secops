// secops 命令行入口：单二进制同时提供守护进程与命令行工具。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"secops/internal/api"
	"secops/internal/audit"
	"secops/internal/av"
	"secops/internal/config"
	"secops/internal/distro"
	"secops/internal/docker"
	"secops/internal/f2b"
	"secops/internal/fw"
	"secops/internal/geo"
	"secops/internal/hostinfo"
	"secops/internal/intel"
	"secops/internal/llm"
	"secops/internal/netutil"
	"secops/internal/netwatch"
	"secops/internal/policy"
	"secops/internal/reconcile"
	"secops/internal/report"
	"secops/internal/rollback"
	"secops/internal/rulefactory"
	"secops/internal/scanwatch"
	"secops/internal/store"
	"secops/internal/suggest"
)

const version = "1.0.0"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "version", "-v", "--version":
		fmt.Printf("secops %s\n", version)
		return 0
	case "help", "-h", "--help":
		usage()
		return 0
	case "env":
		return cmdEnv(args[1:])
	case "fw":
		return cmdFW(args[1:])
	case "peers":
		return cmdPeers(args[1:])
	case "suggest":
		return cmdSuggest(args[1:])
	case "report":
		return cmdReport(args[1:])
	case "docker":
		return cmdDocker(args[1:])
	case "net":
		return cmdNet(args[1:])
	case "intel":
		return cmdIntel(args[1:])
	case "geo":
		return cmdGeo(args[1:])
	case "av":
		return cmdAV(args[1:])
	case "f2b":
		return cmdF2B(args[1:])
	case "scanwatch":
		return cmdScanWatch(args[1:])
	case "nginx-log":
		return cmdNginxLog(args[1:])
	case "netwatch":
		return cmdNetWatch(args[1:])
	case "rdns":
		return cmdRDNS(args[1:])
	case "ai":
		return cmdAI(args[1:])
	case "audit":
		return cmdAudit(args[1:])
	case "guard-watch":
		return cmdGuardWatch(args[1:])
	case "daemon":
		return cmdDaemon(args[1:])
	case "web":
		return cmdWeb(args[1:])
	case "token-init":
		return cmdTokenInit(args[1:])
	case "config":
		return cmdConfig(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "未知子命令 %q\n\n", args[0])
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `secops — Linux 服务器开源安全软件（v1.0.0）

用法: secops <命令> [参数]

  env                          探测本机环境（后端、组件、待确认变更）
  fw plan|apply|confirm|rollback|status
  fw install [--dry-run] [--distro D]
                                按发行版安装 nftables（已有则幂等跳过，需 root）
  net conflict --allow-file A --deny-file D [--json]
  intel sync [--name N] [--file F] | intel list
  geo build --csv C [--country CN] [--key cn] [--write] [--out F] | geo sample --out F
  av install [--dry-run] [--distro D] [--no-service] [--upgrade] [--from-source]
                                按发行版安装 ClamAV 并启用 clamd/freshclam（需 root）；
                                --from-source 在发行版包/官方二进制都不可用时从源码构建 1.4.x
  av scan --path P [--dry-run] [--no-alert] [--action A] [--simulate SIG]
                                单次扫描并处置；命中后按配置即时告警
  av list | av restore ID [--force] | av purge ID --yes
  f2b list | f2b status | f2b render NAME [--out F]\n  f2b filter --all --dir /etc/fail2ban/filter.d | f2b dryrun --log L --filter F\n  f2b unban <jail> <ip> --yes
  f2b jail <模板名> --enable|--disable [--no-reload]
                                按内置模板写 jail.d（安装脚本用它打开默认开启的蜜罐规则；
                                日志不存在时跳过，避免 fail2ban 因 logpath 缺失起不来）
  scanwatch status | scanwatch list [-n N]
                                常驻识别（secopsd 内）的运行态与近期可疑 IP；
                                与 daemon 共用 scanwatch-*.json，不另存一份状态
  scanwatch [--log L] [--follow] [--rdns]
                                手工回放 access log 识别疑似扫描/机器节奏（只输出事件，不封禁）
  nginx-log [--dry-run] [--no-reload] [--no-trap]
                                让 nginx 产出 access.secops.log 与蜜罐日志 secops-trap.log
                                （安装脚本自动调用，幂等，没有 nginx 就跳过；改前备份，
                                nginx -t 通过才 reload；同时铺 logrotate 片段）
  netwatch install [--dry-run] [--no-reload]
                                自动配置 netwatch 数据源（部署脚本调用，幂等）：
                                探测 conntrack 可用则直接启用（只写 config.json）；
                                不可用则自动铺 nft-log（日志目录/文件 + rsyslog 路由
                                + nft 表 log 规则 + reload rsyslog），无需用户另行配置
  rdns <ip> [--ua UA]           爬虫 rDNS 正反查（verified/mismatch/unknown）
  ai draft --log-source S --log F [--hint T] [--lines N]
                                生成 fail2ban 规则草案（严格 JSON + 干跑，不自动生效）
  ai list | ai show ID           查看草案与干跑结果
  ai approve ID --yes            人工确认（先进入 log-only 影子期，写 fail2ban）
  ai promote ID --yes            人工确认后切换为正式封禁（不调用 fw apply）
  audit verify | audit tail [-n N]
  guard-watch [--token T]       到点未确认则回滚（供 systemd-run 调用）
  daemon                        启动本地管理 API（unix socket，不监听网络）+ 自愈/巡检/报告/病毒扫描调度
  token-init [--force]          生成/轮换 Web 管理令牌（0600）
  config show                  打印配置（密码打码）
  config allow-uid --uid N     把 uid 加入 api.allow_uids（安装脚本用，幂等）
  web [--listen H:P]            启动管理面（静态页 + 反代 /api，仅回环）
  peers                         打印当前管理入口候选 IP + 云厂商控制台提示
  suggest scan|list|accept --id X|dismiss --id X
                                容器暴露面 → 待确认建议（接受仍走 60s 确认窗口）
  docker list|attach|prune       docker 网络治理：对照网桥 / 纳入新网桥 / 清理失效网桥
  report status                 报告计划（日报/周报/月报）+ 通道告警 + 最近发送 + 归档
  report gen <daily|weekly|monthly> [-dry-run] [-force] [-stdout]
                                立即生成一份报告（默认按计划窗口；-dry-run 只打印不发送）
  report set --kind K [-enable|-disable] [-at "08:30"] [-to "a@b,c@d"]
              [-channels file,mail] [-subject 前缀] [-include-names]
                                改某一类报告的接收人与时间（写 report-plan.json）
  fw reconcile [--boot]         检查/自愈（重启丢规则、超期 pending、网桥漂移）

通用参数: -config <路径>  -root <数据目录覆盖>

安全纪律:
  * 任何针对防火墙的写操作都会先落快照，apply 后进入确认窗口，超时自动回滚。
  * 严格模式（allow_only）请务必保留带外通道（云控制台/串口/IPMI）。
`)
}

// ---------- 装配 ----------

type base struct {
	cfg       *config.Config
	p         config.Paths
	lg        *audit.Log
	llmClient *llm.Client
}

func newFS(name string) (*flag.FlagSet, *string, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cp := fs.String("config", "/etc/secops/config.json", "配置文件路径")
	root := fs.String("root", "", "覆盖数据根目录")
	return fs, cp, root
}

func loadBase(configPath, root string) (*base, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	if root != "" {
		cfg.Rebase(root)
	}
	// 校验统一在运行时设置合并之后进行：AI 的 enabled 来自 config.json，
	// 而 model/models 由界面写入运行时设置文件，先校验会因 model 尚未合并而误报。
	// 保证数据目录与 root 自洽（config 里的绝对路径可能仍指着出厂根）。
	// 出厂根下不需要迁移：否则 /etc/secops/web.token 会被搬到 /var/lib/secops，
	// 和文档、systemd 单元里的路径对不上。
	if cfg.Root != config.DefaultRoot {
		cfg.Rebase(cfg.Root)
	}
	p := cfg.Paths()
	// 管理台回填的 key / 启停（data 目录 0600），优先级高于 config.json
	if err := cfg.ApplyRuntimeFeeds(p.StateDir); err != nil {
		return nil, err
	}
	// 管理台改的扫描计划 / 告警通道 / GeoIP 开关（同一个数据目录，0600）
	if err := cfg.ApplyRuntimeSettings(p.StateDir); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.ValidateAI(); err != nil {
		return nil, err
	}
	if err := p.EnsureDirs(); err != nil {
		return nil, err
	}
	lg, err := audit.Open(p.AuditPath)
	if err != nil {
		return nil, err
	}
	return &base{cfg: cfg, p: p, lg: lg}, nil
}

// suggestBrief 给 env 提供"待确认建议条数"这一行，避免用户还得再记一条命令。
func suggestBrief(p config.Paths) map[string]any {
	st, err := suggest.LoadStore(suggest.Path(p.StateDir))
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	return map[string]any{"open": suggest.OpenCount(st), "path": suggest.Path(p.StateDir)}
}

// avScheduleView 给 env 输出扫描计划与游标，便于确认"定时任务到底有没有在跑"。
func avScheduleView(cfg *config.Config, p config.Paths) map[string]any {
	st, err := av.LoadScanState(av.ScanStatePath(p.StateDir))
	v := map[string]any{
		"enabled":             cfg.AV.Enabled,
		"full_scan_enabled":   cfg.AV.FullScanEnabled,
		"full_scan_at":        cfg.AV.FullScanAt,
		"incremental_enabled": cfg.AV.IncrementalEnabled,
		"incremental_minutes": cfg.AV.IncrementalMinutes,
		"alert_channels":      av.AlertChannels(cfg),
	}
	if err == nil {
		v["last_full"] = st.LastFull
		v["last_incremental"] = st.LastIncremental
		v["last_hits"] = st.LastHits
		if st.LastError != "" {
			v["last_error"] = st.LastError
			v["last_error_at"] = st.LastErrorAt
		}
	} else {
		v["state_error"] = err.Error()
	}
	return v
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

func die(err error) int {
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		return 1
	}
	return 0
}

func lookPath(name string) string {
	if p, err := filepath.Glob("/usr/sbin/" + name); err == nil && len(p) > 0 {
		return p[0]
	}
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/bin", "/usr/local/sbin"} {
		fp := filepath.Join(dir, name)
		if st, err := os.Stat(fp); err == nil && !st.IsDir() {
			return fp
		}
	}
	return ""
}

// ---------- env ----------

func cmdEnv(args []string) int {
	fs, cp, root := newFS("env")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	tools := map[string]string{}
	for _, t := range []string{"nft", "ipset", "clamdscan", "clamscan", "freshclam", "fail2ban-client", "fail2ban-regex", "systemd-run"} {
		if p := lookPath(t); p != "" {
			tools[t] = p
		}
	}
	out := map[string]any{
		"version": version,
		"backend": fw.Probe(),
		"paths":   b.p,
		"tools":   tools,
		"docker":  docker.Detect(),
		"suggest": suggestBrief(b.p),
		"av_scan": avScheduleView(b.cfg, b.p),
	}
	if p, ok, _ := rollback.ReadPending(b.p.PendingPath); ok {
		out["pending"] = p
	}
	printJSON(out)
	return 0
}

// ---------- fw ----------

func cmdFW(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: secops fw plan|apply|confirm|rollback|status|install")
		return 2
	}
	switch args[0] {
	case "plan":
		return fwPlan(args[1:])
	case "apply":
		return fwApply(args[1:])
	case "confirm":
		return fwConfirm(args[1:])
	case "rollback":
		return fwRollback(args[1:])
	case "status":
		return fwStatus(args[1:])
	case "reconcile":
		return fwReconcile(args[1:])
	case "install":
		return fwInstall(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "未知 fw 子命令 %q\n", args[0])
		return 2
	}
}

// fwInstall 按发行版安装 nftables；已有 nft 时幂等短路，不加载任何规则。
func fwInstall(args []string) int {
	fs, _, _ := newFS("fw install")
	dry := fs.Bool("dry-run", false, "只打印将执行的命令与发行版判断")
	d := fs.String("distro", "", "覆盖发行版（debian|rhel|fedora|suse|arch|alpine 或 os-release ID）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var plan fw.InstallPlan
	var err error
	if *d != "" {
		plan, err = fw.PlanInstallByID(*d)
	} else {
		var info distro.Info
		info, err = distro.Detect()
		if err == nil {
			plan, err = fw.PlanInstall(info)
		}
	}
	if err != nil {
		return die(err)
	}
	res := fw.Install(plan, fw.InstallOptions{DryRun: *dry})
	printJSON(res)
	if res.Error != "" {
		fmt.Fprintln(os.Stderr, res.Error)
		return 1
	}
	return 0
}

func fwPlan(args []string) int {
	fs, cp, root := newFS("fw plan")
	pp := fs.String("policy", "", "策略文件（默认 <root>/policy/fw.json）")
	rulesOnly := fs.Bool("rules", false, "只输出渲染后的 nft 规则文本（便于 nft -c 直检）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	if *pp == "" {
		*pp = filepath.Join(b.p.PolicyDir, "fw.json")
	}
	spec, err := policy.LoadMerged(*pp, "")
	if err != nil {
		return die(err)
	}
	idx, err := policy.LoadGeoIndex(b.p.StatePath)
	if err != nil {
		return die(err)
	}
	comp, err := policy.CompileWithGeo(spec, b.cfg.Firewall.Table, idx)
	if err != nil {
		return die(err)
	}
	text, err := fw.Plan(comp.RS)
	if err != nil {
		return die(err)
	}
	nftc := "ok"
	if err := fw.Validate(comp.RS); err != nil {
		nftc = err.Error()
	}
	if *rulesOnly {
		fmt.Println(text)
		return 0
	}
	// 只输出一个 JSON 文档：规则文本放在 nft 字段里，避免下游 json.Unmarshal 被追加文本打断
	printJSON(map[string]any{
		"counts":            comp.RS.Counts(),
		"blocking":          comp.Blocking(),
		"deny_covers_allow": comp.DenyCoversAllow,
		"allow_covers_deny": comp.AllowCoversDeny,
		"warnings":          comp.Warnings,
		"docker":            dockerPlanView(spec, comp),
		"nft_check":         nftc,
		"nft":               text,
	})
	if comp.Blocking() {
		fmt.Fprintln(os.Stderr, "结论: 存在『黑名单覆盖白名单』冲突，apply 会被拒绝。")
		return 3
	}
	return 0
}

// dockerPlanView 给出容器侧真实暴露面，并指出未被策略覆盖的部分。
//
// 重点：Docker 的 -p 0.0.0.0:hostport 由 docker-proxy/nft DNAT 直接放行，
// secops 的 input 链根本没有机会拦截 —— 这种"看起来已经防护"的状态必须显式告警。
func dockerPlanView(spec policy.Spec, comp policy.Compiled) map[string]any {
	info := docker.Detect()
	v := map[string]any{
		"enabled":    spec.Docker.Enabled,
		"running":    info.Running(),
		"ifaces":     info.Ifaces,
		"containers": info.Containers,
	}
	if !spec.Docker.Enabled {
		pub := info.PublicPorts()
		if len(pub) > 0 {
			// 只保留必要字段，避免把无关容器信息带进日志
			list := make([]string, 0, len(pub))
			for _, p := range pub {
				list = append(list, fmt.Sprintf("%s:%s(%d->%d)", p.Proto, p.HostIP, p.HostPort, p.InnerPort))
			}
			v["unmanaged_public_ports"] = list
			v["hint"] = "以上容器端口经 DNAT 直接对外，secops 的 input 链无法拦截；开启策略 docker.enabled 或改为绑定 127.0.0.1"
		}
	} else {
		v["port_allows"] = len(comp.RS.PortAllows)
		v["ifaces_in_ruleset"] = len(comp.RS.Docker.Ifaces)
	}
	return v
}

func fwApply(args []string) int {
	fs, cp, root := newFS("fw apply")
	pp := fs.String("policy", "", "策略文件")
	dry := fs.Bool("dry-run", false, "只渲染，不触碰内核")
	noGuard := fs.Bool("no-guard", false, "跳过确认窗口（不推荐）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	if *pp == "" {
		*pp = filepath.Join(b.p.PolicyDir, "fw.json")
	}
	spec, err := policy.LoadMerged(*pp, "")
	if err != nil {
		return die(err)
	}
	idx, err := policy.LoadGeoIndex(b.p.StatePath)
	if err != nil {
		return die(err)
	}
	comp, err := policy.CompileWithGeo(spec, b.cfg.Firewall.Table, idx)
	if err != nil {
		return die(err)
	}
	res, err := policy.Apply(b.cfg, b.p, comp, "cli", "fw apply", *dry, b.lg)
	if err != nil {
		if comp.Blocking() {
			fmt.Fprintf(os.Stderr, "拒绝应用: %v\n冲突明细:\n", err)
			for _, cf := range comp.DenyCoversAllow {
				fmt.Fprintf(os.Stderr, "  - %s\n", cf)
			}
			return 3
		}
		return die(err)
	}
	printJSON(res)
	if *dry || *noGuard || res.Pending == nil {
		return 0
	}
	fmt.Printf("\n已应用，等待确认（%d 秒后自动回滚）\n", b.cfg.Guard.ConfirmSeconds)
	fmt.Printf("  确认: secops fw confirm %s\n", res.Pending.Token)
	fmt.Printf("  回滚: secops fw rollback %s\n", res.Pending.SnapshotID)
	fmt.Printf("  到点自动回滚（推荐，防止确认丢失）:\n")
	fmt.Printf("    systemd-run --on-active=%ds --unit=secops-guard --collect secops guard-watch --token %s\n",
		b.cfg.Guard.ConfirmSeconds, res.Pending.Token)
	return 0
}

func fwConfirm(args []string) int {
	fs, cp, root := newFS("fw confirm")
	_ = fs.Bool("dummy", false, "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) != 1 {
		fmt.Fprintln(os.Stderr, "用法: secops fw confirm <token>")
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	if err := policy.Confirm(b.p, rest[0], "cli", b.lg); err != nil {
		return die(err)
	}
	fmt.Println("已确认，变更生效")
	return 0
}

func fwRollback(args []string) int {
	fs, cp, root := newFS("fw rollback")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) != 1 {
		fmt.Fprintln(os.Stderr, "用法: secops fw rollback <snapshot_id>")
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	if err := policy.Rollback(b.p, rest[0], b.cfg.Firewall.Table, "cli", "manual rollback", b.lg); err != nil {
		return die(err)
	}
	fmt.Println("已回滚到快照", rest[0])
	return 0
}

func fwStatus(args []string) int {
	fs, cp, root := newFS("fw status")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	out := map[string]any{"backend": fw.Probe(), "table": b.cfg.Firewall.Table}
	if p, ok, _ := rollback.ReadPending(b.p.PendingPath); ok {
		out["pending"] = p
	}
	if cs, err := fw.ReadCounters(b.cfg.Firewall.Table); err == nil {
		out["counters"] = cs
	}
	printJSON(out)
	return 0
}

// ---------- net ----------

func cmdNet(args []string) int {
	if len(args) == 0 || args[0] != "conflict" {
		fmt.Fprintln(os.Stderr, "用法: secops net conflict --allow-file A --deny-file D [--json]")
		return 2
	}
	fs := flag.NewFlagSet("net conflict", flag.ContinueOnError)
	af := fs.String("allow-file", "", "白名单文件")
	df := fs.String("deny-file", "", "黑名单文件")
	js := fs.Bool("json", false, "JSON 输出")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *af == "" || *df == "" {
		fmt.Fprintln(os.Stderr, "必须同时指定 --allow-file 与 --deny-file")
		return 2
	}
	allow, err := netutil.ParseFile(*af)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取白名单失败: %v\n", err)
		return 1
	}
	deny, err := netutil.ParseFile(*df)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取黑名单失败: %v\n", err)
		return 1
	}
	acd, dca := netutil.CheckConflicts(netutil.Aggregate(allow), netutil.Aggregate(deny))
	if *js {
		printJSON(map[string]any{
			"allow_covers_deny": acd,
			"deny_covers_allow": dca,
			"blocking":          len(dca) > 0,
		})
	} else {
		fmt.Printf("白名单 %d 条，黑名单 %d 条\n", len(allow), len(deny))
		printConflicts("allow_covers_deny（黑名单条目不生效，会被抑制）", acd)
		printConflicts("deny_covers_allow（白名单不生效，可能导致失联）", dca)
	}
	if len(dca) > 0 {
		return 3
	}
	return 0
}

func printConflicts(title string, cs []netutil.Conflict) {
	fmt.Printf("\n%s: %d 条\n", title, len(cs))
	for i, c := range cs {
		if i >= 20 {
			fmt.Printf("  ...（仅显示前 20 条）\n")
			break
		}
		fmt.Printf("  - %s\n", c)
	}
}

// ---------- intel ----------

func cmdIntel(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: secops intel sync|list")
		return 2
	}
	switch args[0] {
	case "sync":
		return intelSync(args[1:])
	case "list":
		return intelList(args[1:])
	default:
		return 2
	}
}

func intelSync(args []string) int {
	fs, cp, root := newFS("intel sync")
	name := fs.String("name", "", "只同步指定源")
	file := fs.String("file", "", "用本地文件代替网络拉取（离线导入）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	st, err := store.Load(b.p.StatePath)
	if err != nil {
		return die(err)
	}
	opts := intel.Options{MinPrefixBits: b.cfg.Intel.MinPrefixBits}
	for _, s := range b.cfg.Guard.RescueIPs {
		if a, e := netip.ParseAddr(s); e == nil {
			opts.ExcludeAddrs = append(opts.ExcludeAddrs, a)
		}
	}
	var results []intel.SyncResult
	for _, feed := range b.cfg.Intel.Feeds {
		if !feed.Enabled || (*name != "" && feed.Name != *name) {
			continue
		}
		prev, ok := st.Feeds[feed.Name]
		var prevp *store.FeedState
		if ok {
			prevp = &prev
		}
		newSt, res, err := intel.Sync(context.Background(), feed, prevp, opts, *file)
		st.Feeds[feed.Name] = newSt
		if err != nil {
			res.Anomalous = true
			results = append(results, res)
			b.lg.Append(audit.Entry{Actor: "cli", Action: "intel.sync", Target: feed.Name, Result: "error",
				Detail: map[string]any{"error": err.Error()}})
			continue
		}
		results = append(results, res)
		b.lg.Append(audit.Entry{Actor: "cli", Action: "intel.sync", Target: feed.Name, Result: "ok",
			Detail: map[string]any{"kept": res.Kept, "added": res.Added, "removed": res.Removed}})
	}
	if err := st.Save(b.p.StatePath); err != nil {
		return die(err)
	}
	printJSON(results)
	return 0
}

func intelList(args []string) int {
	fs, cp, root := newFS("intel list")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	st, err := store.Load(b.p.StatePath)
	if err != nil {
		return die(err)
	}
	type row struct {
		Name      string    `json:"name"`
		Count     int       `json:"count"`
		UpdatedAt time.Time `json:"updated_at"`
		License   string    `json:"license,omitempty"`
		LastError string    `json:"last_error,omitempty"`
	}
	rows := []row{}
	for k, v := range st.Feeds {
		rows = append(rows, row{Name: k, Count: v.Count, UpdatedAt: v.UpdatedAt, License: v.License, LastError: v.LastError})
	}
	printJSON(rows)
	return 0
}

// ---------- geo ----------

func cmdGeo(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: secops geo build|sample")
		return 2
	}
	switch args[0] {
	case "build":
		return geoBuild(args[1:])
	case "sample":
		return geoSample(args[1:])
	default:
		return 2
	}
}

func geoBuild(args []string) int {
	fs, cp, root := newFS("geo build")
	csvPath := fs.String("csv", "", "GeoIP CSV 路径（DB-IP City Lite 格式）")
	key := fs.String("key", "", "集合名（默认取 country 小写）")
	country := fs.String("country", "", "ISO 国家码，如 CN")
	province := fs.String("province", "", "州/省名（可选）")
	skipHeader := fs.Bool("skip-header", false, "跳过首行表头")
	write := fs.Bool("write", false, "写入状态库供 fw 渲染使用")
	out := fs.String("out", "", "同时输出 elements 文本到文件")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	if *csvPath == "" {
		fmt.Fprintln(os.Stderr, "必须指定 --csv（可用 secops geo sample --out x.csv 生成样本）")
		return 2
	}
	if *key == "" {
		*key = strings.ToLower(*country)
	}
	if *key == "" {
		fmt.Fprintln(os.Stderr, "必须指定 --key 或 --country")
		return 2
	}
	f, err := os.Open(*csvPath)
	if err != nil {
		return die(err)
	}
	defer f.Close()

	start := time.Now()
	pref, matched, total, err := geo.Build(f, geo.Options{
		Country: *country, Province: *province, SkipHeader: *skipHeader, MaxEntries: 500000,
	})
	if err != nil {
		return die(err)
	}
	elapsed := time.Since(start)
	text := netutil.Elements(pref)
	if *out != "" {
		if err := os.WriteFile(*out, []byte(text), 0o600); err != nil {
			return die(err)
		}
	}
	if *write {
		st, err := store.Load(b.p.StatePath)
		if err != nil {
			return die(err)
		}
		var entries []string
		for _, l := range strings.Split(text, ",") {
			if t := strings.TrimSpace(l); t != "" {
				entries = append(entries, t)
			}
		}
		// 同一列序既可能来自 DB-IP，也可能来自在线下载的 GeoLite2 转换结果；
		// 来源标签不能写死，否则界面上会误导成"DB-IP"。
		source := "DB-IP City Lite (CC BY 4.0)"
		if strings.Contains(strings.ToLower(filepath.Base(*csvPath)), "geolite2") {
			source = "MaxMind GeoLite2 Country"
		}
		st.Geo[*key] = store.GeoState{Key: *key, Mode: b.cfg.Geo.Mode,
			Source: source, BuiltAt: time.Now().UTC(), Entries: entries}
		if err := st.Save(b.p.StatePath); err != nil {
			return die(err)
		}
	}
	printJSON(map[string]any{
		"key": *key, "matched_rows": matched, "total_rows": total,
		"prefixes": len(pref), "build_ms": elapsed.Milliseconds(),
		"sample_source": "合成样本，仅用于离线自测（非真实地理数据）",
	})
	return 0
}

func geoSample(args []string) int {
	fs := flag.NewFlagSet("geo sample", flag.ContinueOnError)
	out := fs.String("out", "", "写到指定文件；为空则打印到 stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *out == "" {
		fmt.Print(geo.SampleCSV())
		return 0
	}
	if err := os.WriteFile(*out, []byte(geo.SampleCSV()), 0o600); err != nil {
		return die(err)
	}
	fmt.Println("已写入", *out)
	return 0
}

// ---------- av ----------

func cmdAV(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: secops av engines|scan|list|restore|purge|install|lmd-update")
		return 2
	}
	switch args[0] {
	case "engines":
		return avEngines(args[1:])
	case "lmd-update":
		return avLMDUpdate(args[1:])
	case "install":
		return avInstall(args[1:])
	case "scan":
		return avScan(args[1:])
	case "list":
		return avList(args[1:])
	case "restore":
		return avRestore(args[1:])
	case "purge":
		return avPurge(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "未知 av 子命令 %q\n", args[0])
		return 2
	}
}

// avInstall 按发行版安装 ClamAV；需要 root（服务与包管理器）。
func avInstall(args []string) int {
	fs, _, _ := newFS("av install")
	dry := fs.Bool("dry-run", false, "只打印将执行的命令，不安装")
	distro := fs.String("distro", "", "覆盖发行版（debian|rhel|fedora|suse|arch|alpine 或 os-release ID）")
	wait := fs.Int("wait-seconds", 0, "等待病毒库下载的秒数（0=自动：包安装 180，源码安装 1800）")
	noSvc := fs.Bool("no-service", false, "只装包，不启用/启动 clamd 与 freshclam")
	upgrade := fs.Bool("upgrade", false, "已装版本低于上游推荐 1.4.x 时，先卸载旧版再安装（glibc < 2.34 会明确报错）")
	fromSource := fs.Bool("from-source", false, "发行版包太旧且官方二进制装不上时，从源码构建 ClamAV 1.4.x 到 /opt/clamav（需 root、约 6 GB 磁盘、约 4 分钟编译）")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var plan av.InstallPlan
	var err error
	if *distro != "" {
		plan, err = av.PlanInstallByID(*distro)
	} else {
		var d av.Distro
		d, err = av.DetectDistro()
		if err == nil {
			plan, err = av.PlanInstall(d)
		}
	}
	if err != nil {
		return die(err)
	}
	res := av.Install(plan, av.InstallOptions{DryRun: *dry, WaitSeconds: *wait, NoService: *noSvc, Upgrade: *upgrade, FromSource: *fromSource})
	printJSON(res)
	if res.Error != "" {
		fmt.Fprintln(os.Stderr, res.Error)
		return 1
	}
	return 0
}

// avEngines 打印三把引擎（ClamAV / YARA / LMD）与实时监控的当前状态。
// 与 Web「扫描引擎」状态区使用同一份数据，避免两处口径不一致。
func avEngines(args []string) int {
	fs, cp, root := newFS("av engines")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	out := map[string]any{
		"engines":  av.Inventory(b.p.StateDir, b.cfg.AV.YaraRulesDirs),
		"realtime": av.RealtimeSnapshot(b.cfg),
	}
	// 实时监控的计数只存在 secopsd 进程里。CLI 不去连 daemon socket（同一 socket
	// 上最小请求会等不到响应头），而是明确告诉用户去管理台看运行态。
	if b.cfg.AV.RealtimeEnabled {
		rt := av.RealtimeSnapshot(b.cfg)
		rt.Message = "实时监控由 secopsd 维护：CLI 只显示配置，运行计数/命中请从管理台或 daemon 的 /api/v1/av/status 查看"
		out["realtime"] = rt
	}
	printJSON(out)
	return 0
}

// avLMDUpdate 更新 LMD 签名并链接进 ClamAV、重载 clamd（需要 root）。
func avLMDUpdate(args []string) int {
	fs, _, _ := newFS("av lmd-update")
	timeout := fs.Int("timeout-seconds", 300, "等待 maldet 更新完成的秒数")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	res := av.UpdateLMD(context.Background(), time.Duration(*timeout)*time.Second)
	printJSON(res)
	if !res.OK {
		fmt.Fprintln(os.Stderr, res.Error)
		return 1
	}
	return 0
}

func avScan(args []string) int {
	fs, cp, root := newFS("av scan")
	path := fs.String("path", "", "要扫描的路径")
	action := fs.String("action", "", "覆盖配置的处置动作：quarantine|delete|alert")
	dry := fs.Bool("dry-run", false, "只报告不处置")
	sim := fs.String("simulate", "", "演练用：把指定路径当作命中，不真正调用 ClamAV")
	noAlert := fs.Bool("no-alert", false, "命中后不发送即时告警")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	if *path == "" {
		fmt.Fprintln(os.Stderr, "必须指定 --path")
		return 2
	}
	if *action == "" {
		*action = b.cfg.AV.Action
	}

	q := av.Quarantine{Dir: b.p.QuarDir}
	var hits []av.Hit
	var rep av.ScanReport
	var scanErr error
	if *sim != "" {
		hits = []av.Hit{{Path: *path, Signature: *sim, Engine: "simulated", Raw: "simulated hit"}}
		disp := av.HandleHits(hits, *action, *dry, q, b.lg, "cli")
		now := time.Now()
		rep = av.ScanReport{Mode: "path", Roots: []string{*path}, Engine: "simulated",
			Hits: hits, Disposition: disp, StartedAt: now, FinishedAt: now}
	} else {
		// 与 Web/调度器一致：clamd 没跑先尝试启动，起不来降级 clamscan，而不是直接失败。
		eng, note, derr := av.SelectEngine(true, 30*time.Second)
		if derr != nil {
			return die(derr)
		}
		yr, ynote := av.ResolveYara(b.cfg.AV.ScanYara, b.p.StateDir, b.cfg.AV.YaraRulesDirs)
		rep, scanErr = av.Execute(eng, av.ScanRequest{
			Mode: "path", Roots: []string{*path},
			MaxFileSizeMB: b.cfg.AV.MaxFileSizeMB, Action: *action, DryRun: *dry,
			Yara: yr,
		}, q, b.lg, "cli")
		rep.EngineNote = av.JoinNotes(note, ynote)
		hits = rep.Hits
	}

	for _, h := range rep.Disposition.Handled {
		switch {
		case *dry:
			fmt.Printf("[dry-run] %s 命中 %s → 拟执行 %s %s\n", h.Path, h.Signature, h.Action, h.Note)
		case h.Action == "alert":
			fmt.Printf("[alert] %s 命中 %s（未处置）\n", h.Path, h.Signature)
		case h.Action == "quarantine" && h.Error != "":
			fmt.Fprintf(os.Stderr, "隔离失败 %s: %s\n", h.Path, h.Error)
		case h.Action == "quarantine":
			fmt.Printf("[quarantine] %s → %s（签名 %s）%s\n", h.Path, h.ID, h.Signature, h.Note)
		case h.Action == "delete" && h.Error != "":
			fmt.Fprintf(os.Stderr, "删除失败 %s: %s\n", h.Path, h.Error)
		case h.Action == "delete":
			fmt.Printf("[delete] 已删除 %s（签名 %s）\n", h.Path, h.Signature)
		}
	}

	var alertChannels map[string]string
	if !*dry && len(hits) > 0 {
		av.LogScan(b.lg, "cli", rep)
		if !*noAlert {
			channels, aerr := av.Alert(b.cfg, b.lg, "cli", rep.Mode, rep)
			alertChannels = channels
			if aerr != nil {
				fmt.Fprintf(os.Stderr, "告警发送失败: %v\n", aerr)
			} else if len(channels) > 0 {
				fmt.Fprintf(os.Stderr, "已发送病毒告警（%s）\n", strings.Join(channelNames(channels), ","))
			}
		}
	} else if !*dry {
		av.LogScan(b.lg, "cli", rep)
	}

	if !*dry {
		printJSON(map[string]any{
			"hits": len(hits), "quarantined": len(rep.Disposition.Findings),
			"findings": rep.Disposition.Findings, "deleted": rep.Disposition.Deleted,
			"disposition": rep.Disposition, "errors": rep.Errors,
			"alert_channels": alertChannels,
		})
	}
	if scanErr != nil {
		fmt.Fprintf(os.Stderr, "扫描错误: %v\n", scanErr)
		return 1
	}
	return 0
}

func channelNames(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func avList(args []string) int {
	fs, cp, root := newFS("av list")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	items, err := av.Quarantine{Dir: b.p.QuarDir}.List()
	if err != nil {
		return die(err)
	}
	printJSON(items)
	return 0
}

func avRestore(args []string) int {
	fs, cp, root := newFS("av restore")
	force := fs.Bool("force", false, "目标已存在时强制覆盖")
	id, rest, perr := takeFlagAndPositional(fs, args)
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if perr != nil {
		fmt.Fprintln(os.Stderr, "用法: secops av restore <id> [--force]")
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	f, err := av.Quarantine{Dir: b.p.QuarDir}.Restore(id, *force)
	if err != nil {
		return die(err)
	}
	b.lg.Append(audit.Entry{Actor: "cli", Action: "av.restore", Target: f.Path, Result: "ok",
		Detail: map[string]any{"id": f.ID}})
	fmt.Println("已还原到", f.Path)
	return 0
}

func avPurge(args []string) int {
	fs, cp, root := newFS("av purge")
	yes := fs.Bool("yes", false, "确认永久删除")
	id, rest, perr := takeFlagAndPositional(fs, args)
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if perr != nil || !*yes {
		fmt.Fprintln(os.Stderr, "用法: secops av purge <id> --yes（不可恢复，请确认）")
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	if err := (av.Quarantine{Dir: b.p.QuarDir}).Purge(id); err != nil {
		return die(err)
	}
	b.lg.Append(audit.Entry{Actor: "cli", Action: "av.purge", Target: id, Result: "ok"})
	fmt.Println("已永久删除隔离记录", id)
	return 0
}

// takeFlagAndPositional 把唯一的位置参数（隔离记录 id）从 args 里摘出来，
// 其余 flag 原样返回给 flag 包解析。
//
// Go 的 flag 包遇到第一个非 flag 就停止，`secops av restore <id> --force`
// 这种按 usage 写的命令会静默丢掉 --force/--yes。这里先摘出 id，让 flag
// 写在 id 前面或后面都能生效；多给或漏给 id 都明确报错。
func takeFlagAndPositional(fs *flag.FlagSet, args []string) (string, []string, error) {
	takesValue := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); !ok || !bf.IsBoolFlag() {
			takesValue[f.Name] = true
		}
	})
	var rest, positionals []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			rest = append(rest, a)
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				name = name[:eq]
			} else if takesValue[name] && i+1 < len(args) {
				i++
				rest = append(rest, args[i])
			}
			continue
		}
		positionals = append(positionals, a)
	}
	switch len(positionals) {
	case 0:
		return "", rest, fmt.Errorf("缺少 id")
	case 1:
		return positionals[0], rest, nil
	default:
		return "", rest, fmt.Errorf("多余参数: %v", positionals[1:])
	}
}

// ---------- f2b ----------

func cmdF2B(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: secops f2b list|status|render|filter|dryrun|unban|jail")
		return 2
	}
	switch args[0] {
	case "status":
		st, err := f2b.GetStatus()
		if err != nil {
			return die(err)
		}
		printJSON(st)
		return 0
	case "render":
		return f2bRender(args[1:])
	case "list":
		printJSON(f2b.Templates())
		return 0
	case "filter":
		return f2bFilter(args[1:])
	case "jail":
		return f2bJailCmd(args[1:])
	case "dryrun":
		return f2bDryRun(args[1:])
	case "unban":
		return f2bUnban(args[1:])
	default:
		return 2
	}
}

// f2bFilter 输出自建 filter 定义，供落地到 /etc/fail2ban/filter.d。
func f2bFilter(args []string) int {
	fs := flag.NewFlagSet("f2b filter", flag.ContinueOnError)
	all := fs.Bool("all", false, "输出全部自建 filter")
	dir := fs.String("dir", "", "写入目录（如 /etc/fail2ban/filter.d）；为空则打印")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	filters := f2b.Filters()
	rest := fs.Args()
	if !*all && len(rest) == 0 {
		names := make([]string, 0, len(filters))
		for k := range filters {
			names = append(names, k)
		}
		fmt.Fprintln(os.Stderr, "用法: secops f2b filter <名称>|--all [--dir /etc/fail2ban/filter.d]")
		fmt.Fprintln(os.Stderr, "可用自建 filter:", strings.Join(names, ", "))
		return 2
	}
	pick := rest
	if *all {
		pick = pick[:0]
		for k := range filters {
			pick = append(pick, k)
		}
	}
	rc := 0
	for _, name := range pick {
		text, ok := filters[name]
		if !ok {
			fmt.Fprintf(os.Stderr, "没有自建 filter %q（上游规则由 fail2ban 包自带，无需生成）\n", name)
			rc = 2
			continue
		}
		if *dir == "" {
			fmt.Print(text)
			continue
		}
		if err := os.MkdirAll(*dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "创建目录失败: %v\n", err)
			rc = 1
			continue
		}
		fp := filepath.Join(*dir, name+".conf")
		if err := os.WriteFile(fp, []byte(text), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "写入 %s 失败: %v\n", fp, err)
			rc = 1
			continue
		}
		fmt.Println("已写入", fp)
	}
	return rc
}

func f2bRender(args []string) int {
	fs := flag.NewFlagSet("f2b render", flag.ContinueOnError)
	out := fs.String("out", "", "写入文件；为空则打印")
	ignoreIP := fs.String("ignoreip", "", "永不封禁的地址（空格分隔的 IP/CIDR；留空用本机+私网默认值）")
	shadow := fs.Bool("shadow", false, "影子期：banaction=dummy，只记录不真封")
	// Go 的 flag 包遇到第一个非 flag 参数就停止解析，而本命令习惯写成
	// `f2b render <模板名> --out F`；先把模板名摘出来，两种顺序都支持。
	name := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if name == "" {
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "用法: secops f2b render <模板名> [--out F] [--ignoreip '127.0.0.1/8 ::1 10.0.0.0/8'] [--shadow]")
			return 2
		}
		name = fs.Arg(0)
	}
	p, ok := f2b.Templates()[name]
	if !ok {
		fmt.Fprintf(os.Stderr, "未知模板 %q\n", name)
		return 2
	}
	if *ignoreIP != "" {
		p.IgnoreIP = strings.TrimSpace(*ignoreIP)
	}
	if *shadow {
		p.Action = "dummy"
	}
	text, err := f2b.Render(p, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return die(err)
	}
	if *out == "" {
		fmt.Print(text)
		return 0
	}
	if err := os.WriteFile(*out, []byte(text), 0o600); err != nil {
		return die(err)
	}
	fmt.Println("已写入", *out)
	return 0
}

func f2bDryRun(args []string) int {
	fs := flag.NewFlagSet("f2b dryrun", flag.ContinueOnError)
	logPath := fs.String("log", "", "日志路径")
	filter := fs.String("filter", "", "filter 名或 filter 文件")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *logPath == "" || *filter == "" {
		fmt.Fprintln(os.Stderr, "必须指定 --log 与 --filter")
		return 2
	}
	res, err := f2b.DryRun(*logPath, *filter)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		return 1
	}
	printJSON(res)
	if res.Matched == 0 {
		fmt.Fprintln(os.Stderr, "结论: 命中 0 条，规则与日志格式不匹配，禁止上线（fail2ban 官方也建议先干跑）")
		return 3
	}
	return 0
}

// f2bUnban 解封单个 IP：fail2ban-client set <jail> unbanip <ip>
func f2bUnban(args []string) int {
	fs := flag.NewFlagSet("f2b unban", flag.ContinueOnError)
	jail := fs.String("jail", "", "jail 名")
	ip := fs.String("ip", "", "要解封的 IP")
	yes := fs.Bool("yes", false, "确认执行；不加只打印将执行的命令")
	// 支持 `f2b unban <jail> <ip> --yes`：flag 包遇到位置参数会停止解析，先摘出来。
	var pos []string
	if len(args) >= 2 && !strings.HasPrefix(args[0], "-") && !strings.HasPrefix(args[1], "-") {
		pos, args = args[:2], args[2:]
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *jail == "" && len(pos) > 0 {
		*jail = pos[0]
	}
	if *ip == "" && len(pos) > 1 {
		*ip = pos[1]
	}
	if *jail == "" || *ip == "" {
		fmt.Fprintln(os.Stderr, "用法: secops f2b unban <jail> <ip> [--yes]")
		return 2
	}
	if !*yes {
		fmt.Printf("将执行: fail2ban-client set %s unbanip %s\n确认无误后加 --yes 重试\n", *jail, *ip)
		return 0
	}
	out, err := f2b.Unban(*jail, *ip)
	if err != nil {
		return die(err)
	}
	fmt.Print(out)
	return 0
}

// ---------- audit ----------

func cmdAudit(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: secops audit verify|tail")
		return 2
	}
	switch args[0] {
	case "verify":
		fs, cp, root := newFS("audit verify")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		b, err := loadBase(*cp, *root)
		if err != nil {
			return die(err)
		}
		n, err := audit.Verify(b.p.AuditPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "审计链校验失败（第 %d 条之前有效）: %v\n", n, err)
			return 1
		}
		fmt.Printf("审计链校验通过，共 %d 条\n", n)
		return 0
	case "tail":
		fs, cp, root := newFS("audit tail")
		n := fs.Int("n", 20, "条目数")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		b, err := loadBase(*cp, *root)
		if err != nil {
			return die(err)
		}
		f, err := os.Open(b.p.AuditPath)
		if err != nil {
			return die(err)
		}
		defer f.Close()
		all, err := readLines(f.Name(), *n)
		if err != nil {
			return die(err)
		}
		for _, l := range all {
			fmt.Println(l)
		}
		return 0
	default:
		return 2
	}
}

func readLines(path string, n int) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines, nil
}

// ---------- guard-watch / daemon ----------

func cmdGuardWatch(args []string) int {
	fs, cp, root := newFS("guard-watch")
	token := fs.String("token", "", "只处理指定令牌（防止重复调度）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	p, ok, err := rollback.ReadPending(b.p.PendingPath)
	if err != nil {
		return die(err)
	}
	if !ok {
		fmt.Println("无待确认变更，退出")
		return 0
	}
	if *token != "" && p.Token != *token {
		fmt.Println("令牌不匹配（可能已被确认或已回滚），退出")
		return 0
	}
	// 睡到截止时间（最多再等 confirm_seconds+60s，防止时钟异常导致长睡）
	deadline := p.Deadline
	if max := time.Now().Add(time.Duration(b.cfg.Guard.ConfirmSeconds+60) * time.Second); deadline.After(max) {
		deadline = max
	}
	for time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
		// 中途被确认则 pending 文件消失，立即退出
		if _, ok, _ := rollback.ReadPending(b.p.PendingPath); !ok {
			fmt.Println("变更已被确认，退出")
			return 0
		}
	}
	did, reason, err := rollback.WatchOnce(b.p.PendingPath, func(snapshotID, table string) error {
		return policy.Rollback(b.p, snapshotID, table, "auto-guard", "确认窗口超时，自动回滚", b.lg)
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "自动回滚失败，需要人工介入: %v\n", err)
		return 1
	}
	if did {
		b.lg.Append(audit.Entry{Actor: "auto-guard", Action: "fw.rollback", Target: p.Table, Result: "ok",
			Detail: map[string]any{"why": "confirm-timeout", "reason": reason}})
		fmt.Println("已因确认超时自动回滚")
		return 0
	}
	fmt.Println(reason)
	return 0
}

func cmdDaemon(args []string) int {
	fs, cp, root := newFS("daemon")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	// 构造 AI 模型客户端：daemon 常驻调度需要它。
	if b.cfg.AI.Enabled {
		key, _, kerr := b.cfg.AIKeySource()
		if kerr == nil {
			timeout := time.Duration(b.cfg.AI.TimeoutSeconds) * time.Second
			client, cerr := llm.NewClient(llm.Options{
				Protocol: b.cfg.AI.Protocol, BaseURL: b.cfg.AI.BaseURL,
				Endpoint: b.cfg.AI.Endpoint, Model: b.cfg.AI.Model,
				Key: key, Timeout: timeout, MaxTokens: b.cfg.AI.MaxTokens,
			})
			if cerr == nil {
				b.llmClient = client
			}
		}
	}
	srv := api.New(b.cfg, b.p, b.lg)
	// 启动自愈：nft 规则不跨重启持久化，先恢复再提供服务
	rep := reconcile.Boot(b.cfg, b.p, b.lg)
	printJSON(map[string]any{"boot": rep, "reconcile_seconds": b.cfg.Guard.ReconcileSeconds})
	go reconcile.Watch(b.cfg, b.p, b.lg,
		time.Duration(b.cfg.Guard.ReconcileSeconds)*time.Second, nil)
	if b.cfg.Suggest.Enabled {
		go suggest.Watch(b.cfg, b.p, time.Duration(b.cfg.Suggest.ScanSeconds)*time.Second, nil)
	}
	// 报告调度：每 30 秒检查一次有没有到点没发的日报/周报/月报。
	// 与 av.Watch / scanwatch.Watch 一致：始终启动，由逐类 Schedule.Enabled 决定是否真正触发，
	// 避免"Web 上设置了日报但 cfg.Report.Enabled=false 导致整条调度链不启动、收不到报告"。
	go report.Watch(b.cfg, b.p, b.lg, 30*time.Second, nil, func() map[string]bool {
		return scanwatch.LoadIgnoreIPSet(b.p.StateDir)
	})
	// 病毒扫描调度：全盘（默认周日 03:00）+ 增量（默认 10 分钟）。
	// 计划可在管理台随时改，所以始终启动调度器（未启用时每轮空转一次）。
	go av.Watch(b.cfg, b.p, b.lg, 30*time.Second, nil)
	// 实时监控与定时调度并行：inotify 负责"落地即检"，没装 inotify-tools 时
	// 会把原因写进状态与审计，不会静默不监控。
	go av.WatchRealtime(b.cfg, b.p, b.lg, nil)
	// 可疑扫描识别：常驻读 nginx access log，只产出事件（审计 + 告警），
	// 不写防火墙。开关/阈值在管理台可改，所以始终启动循环（未启用时空转）。
	go scanwatch.Watch(b.cfg, b.p, b.lg, nil)
	// 网络层端口扫描识别：常驻读 conntrack / nft 日志，只产出事件（审计 + 告警），
	// 不写防火墙。开关/阈值在管理台可改，所以始终启动循环（未启用时空转）。
	go netwatch.Watch(b.cfg, b.p, b.lg, nil)
	// AI 规则工厂每日调度：始终启动，由 cfg.AI.DailyAt 和 cfg.AI.LogSources 决定是否触发。
	if b.cfg.AI.Enabled && b.llmClient != nil {
		go rulefactory.Watch(b.cfg, b.p, b.lg, b.llmClient, 30*time.Second, nil)
	}

	fmt.Printf("secops daemon 监听 unix://%s\n", b.cfg.APISocket)
	if err := srv.Serve(); err != nil {
		return die(err)
	}
	return 0
}

// ---------- fw reconcile ----------

// fwReconcile 默认只检查；加 --boot 才执行自愈（回滚超期变更 + 恢复缺失的表）。
func fwReconcile(args []string) int {
	fs, cp, root := newFS("fw reconcile")
	boot := fs.Bool("boot", false, "执行自愈：回滚超期变更、恢复被清掉的表")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	if !*boot {
		st := reconcile.Check(b.cfg, b.p)
		printJSON(st)
		if !st.TablePresent {
			fmt.Fprintln(os.Stderr, "提示: 表未生效，可执行 secops fw reconcile --boot 恢复（需 root）")
			return 1
		}
		return 0
	}
	rep := reconcile.Boot(b.cfg, b.p, b.lg)
	printJSON(rep)
	if rep.Error != "" {
		return 1
	}
	return 0
}

// ---------- peers ----------

// cmdPeers 输出"当前管理入口候选 IP + 云厂商控制台提示"。
//
// 刻意不自动写策略：把某个 IP 加进 allow 是安全决策，必须由人确认。
func cmdPeers(args []string) int {
	fs, cp, root := newFS("peers")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	v := hostinfo.Vendor("")
	sug := hostinfo.BuildSuggestions(b.cfg.Guard.RescueIPs, v, hostinfo.SSHPeers())
	printJSON(sug)
	return 0
}

// ---------- suggest ----------

// cmdDocker 是 docker 网络治理的 CLI 入口（与 Web 的 /api/v1/docker/* 同一套事务）。
//
//	list   策略网桥 vs 主机网桥的对照
//	attach 把主机上存在、策略里没写的网桥纳入 forward 治理（写 overlay，不动 fw.json）
//	prune  把策略里还写着、主机上已经没有的 docker 网桥从编译视图里移除
func cmdDocker(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: secops docker list|attach|prune")
		return 2
	}
	fs, cp, root := newFS("docker " + args[0])
	pp := fs.String("policy", "", "策略文件（默认 <root>/policy/fw.json）")
	dry := fs.Bool("dry-run", false, "只打印将要做的变更，不 apply")
	only := fs.String("ifaces", "", "只处理这几个网桥（逗号分隔）；留空表示全部")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	b, err := loadBase(*cp, *root)
	if err != nil {
		return die(err)
	}
	if *pp == "" {
		*pp = filepath.Join(b.p.PolicyDir, "fw.json")
	}
	spec, err := policy.LoadMerged(*pp, policy.OverlayPath(b.p.PolicyDir))
	if err != nil {
		return die(err)
	}
	info := docker.Detect()
	v := suggest.ViewIface(spec, info)

	var want []string
	for _, x := range strings.Split(*only, ",") {
		if x = strings.TrimSpace(x); x != "" {
			want = append(want, x)
		}
	}
	sel := func(list []string) []string {
		if len(want) == 0 {
			return list
		}
		// 点名时以参数为准（是否真失效交给 PruneIfaces → CanDrop 复核）
		return want
	}

	switch args[0] {
	case "list":
		printJSON(v)
		return 0
	case "attach":
		add := sel(v.Missing)
		if len(add) == 0 {
			fmt.Println("没有需要纳入的新网桥")
			return 0
		}
		if *dry {
			printJSON(map[string]any{"would_attach": add, "enable_docker": true})
			return 0
		}
		res, _, err := suggest.AttachIfaces(b.cfg, b.p, b.lg, add, "cli")
		if err != nil {
			return die(err)
		}
		printJSON(map[string]any{"added": add, "applied": res.Fw.Applied, "pending": res.Pending})
		if res.Pending != nil {
			fmt.Printf("\n已应用，%d 秒内确认: secops fw confirm %s\n", b.cfg.Guard.ConfirmSeconds, res.Pending.Token)
		}
		return 0
	case "prune":
		rm := sel(v.Stale)
		if len(rm) == 0 {
			fmt.Println("没有失效网桥可清理")
			return 0
		}
		if err := func() error {
			info := docker.Detect()
			for _, i := range rm {
				if e := suggest.CanDrop(info, i); e != nil {
					return e
				}
			}
			return nil
		}(); err != nil {
			return die(err)
		}
		if *dry {
			printJSON(map[string]any{"would_remove": rm})
			return 0
		}
		res, _, err := suggest.PruneIfaces(b.cfg, b.p, b.lg, rm, "cli")
		if err != nil {
			return die(err)
		}
		printJSON(map[string]any{"removed": rm, "applied": res.Fw.Applied, "pending": res.Pending})
		if res.Pending != nil {
			fmt.Printf("\n已应用，%d 秒内确认: secops fw confirm %s\n", b.cfg.Guard.ConfirmSeconds, res.Pending.Token)
		}
		return 0
	default:
		fmt.Fprintf(os.Stderr, "未知 docker 子命令 %q（支持 list|attach|prune）\n", args[0])
		return 2
	}
}

// cmdSuggest 是"容器暴露面 → 待确认建议"的命令行入口。
//
// 与 Web 面板共用同一套事务（suggest.AcceptAndApply）：建议永不自动生效，
// 接受也仍然走 apply + 60s 确认窗口。
func cmdSuggest(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: secops suggest scan|list|accept --id X|dismiss --id X")
		return 2
	}
	switch args[0] {
	case "scan":
		fs, cp, root := newFS("suggest scan")
		pp := fs.String("policy", "", "策略文件（默认 <root>/policy/fw.json）")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		b, err := loadBase(*cp, *root)
		if err != nil {
			return die(err)
		}
		if *pp == "" {
			*pp = filepath.Join(b.p.PolicyDir, "fw.json")
		}
		spec, err := policy.LoadMerged(*pp, "")
		if err != nil {
			return die(err)
		}
		st, err := suggest.ScanAndSave(b.cfg, b.p, spec)
		if err != nil {
			return die(err)
		}
		printJSON(map[string]any{"open": suggest.OpenCount(st), "items": st.Items})
		return 0

	case "list":
		fs, cp, root := newFS("suggest list")
		all := fs.Bool("all", false, "包含已接受/已忽略")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		b, err := loadBase(*cp, *root)
		if err != nil {
			return die(err)
		}
		st, err := suggest.LoadStore(suggest.Path(b.p.StateDir))
		if err != nil {
			return die(err)
		}
		var items []suggest.Item
		for _, it := range st.Items {
			if !*all && it.Status != suggest.StatusOpen {
				continue
			}
			items = append(items, it)
		}
		printJSON(map[string]any{"open": suggest.OpenCount(st), "items": items})
		return 0

	case "accept":
		fs, cp, root := newFS("suggest accept")
		pp := fs.String("policy", "", "策略文件")
		id := fs.String("id", "", "建议 ID（suggest list 里可见）")
		cidrs := fs.String("cidrs", "", "allow_port 动作的来源网段，逗号分隔；留空回退全局 allow")
		dry := fs.Bool("dry-run", false, "只校验并打印将要应用的变更")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *id == "" {
			fmt.Fprintln(os.Stderr, "缺少 --id")
			return 2
		}
		b, err := loadBase(*cp, *root)
		if err != nil {
			return die(err)
		}
		if *pp == "" {
			*pp = filepath.Join(b.p.PolicyDir, "fw.json")
		}
		var list []string
		for _, x := range strings.Split(*cidrs, ",") {
			if x = strings.TrimSpace(x); x != "" {
				list = append(list, x)
			}
		}
		if *dry {
			base, err := policy.Load(*pp)
			if err != nil {
				return die(err)
			}
			ov, err := policy.LoadOverlay(policy.OverlayPath(b.p.PolicyDir))
			if err != nil {
				return die(err)
			}
			st, err := suggest.LoadStore(suggest.Path(b.p.StateDir))
			if err != nil {
				return die(err)
			}
			it, ok := suggest.Find(st, *id)
			if !ok {
				return die(fmt.Errorf("建议 %q 不存在", *id))
			}
			newOv, err := suggest.Accept(ov, it, list)
			if err != nil {
				return die(err)
			}
			idx, err := policy.LoadGeoIndex(b.p.StatePath)
			if err != nil {
				return die(err)
			}
			c, err := policy.CompileWithGeo(policy.ApplyOverlay(base, newOv), b.cfg.Firewall.Table, idx)
			if err != nil {
				return die(err)
			}
			printJSON(map[string]any{
				"dry_run":  true,
				"action":   it.Action,
				"overlay":  newOv,
				"counts":   c.RS.Counts(),
				"blocking": c.Blocking(),
				"warnings": c.Warnings,
			})
			return 0
		}
		res, ov, err := suggest.AcceptAndApply(b.cfg, b.p, b.lg, *id, list, "cli")
		if err != nil {
			return die(err)
		}
		printJSON(map[string]any{
			"applied":  true,
			"pending":  res.Pending,
			"warnings": res.Warnings,
			"overlay":  ov,
		})
		return 0

	case "dismiss":
		fs, cp, root := newFS("suggest dismiss")
		id := fs.String("id", "", "建议 ID")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		b, err := loadBase(*cp, *root)
		if err != nil {
			return die(err)
		}
		st, err := suggest.LoadStore(suggest.Path(b.p.StateDir))
		if err != nil {
			return die(err)
		}
		st, err = suggest.MarkDecision(st, *id, suggest.StatusDismissed, "")
		if err != nil {
			return die(err)
		}
		if err := suggest.SaveStore(suggest.Path(b.p.StateDir), st); err != nil {
			return die(err)
		}
		printJSON(map[string]any{"ok": true})
		return 0

	default:
		fmt.Fprintf(os.Stderr, "未知 suggest 子命令 %q\n", args[0])
		return 2
	}
}

// ---------- report（运行日报/周报/月报） ----------

// cmdReport 提供三类报告的"生成 / 计划管理 / 状态查看"。
//
//	status  计划 + 通道告警 + 最近发送 + 归档列表
//	gen     立即生成一份（默认按计划窗口；-dry-run 只打印不归档不投递）
//	set     改某一类的启用状态、时间、接收人、通道
func cmdReport(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: secops report status|gen <daily|weekly|monthly>|set --kind K")
		return 2
	}
	switch args[0] {
	case "status", "list":
		fs, cp, root := newFS("report status")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		b, err := loadBase(*cp, *root)
		if err != nil {
			return die(err)
		}
		printJSON(report.BuildStatus(b.cfg, b.p))
		return 0

	case "gen":
		fs, cp, root := newFS("report gen")
		dry := fs.Bool("dry-run", false, "只渲染，不归档、不投递（可用于验证内容与口径）")
		force := fs.Bool("force", false, "忽略“这一期已发过”的判断，强制重发生成")
		stdout := fs.Bool("stdout", false, "把 Markdown 正文打到标准输出（默认只给 JSON 摘要）")
		at := fs.String("at", "", "指定触发时刻（RFC3339），用于补发某个历史窗口")
		// 类型放第一个位置参数，其余全是 flag：Go 的 flag 包遇到第一个非 flag
		// 就会停止解析，所以这里先摘掉类型再解析，避免 "-config" 被当成位置参数吞掉。
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "用法: secops report gen <daily|weekly|monthly> [-dry-run] [-force] [-stdout]")
			return 2
		}
		k, err := report.ParseKind(args[1])
		if err != nil {
			return die(err)
		}
		if err := fs.Parse(args[2:]); err != nil {
			return 2
		}
		b, err := loadBase(*cp, *root)
		if err != nil {
			return die(err)
		}
		o := report.RunOptions{DryRun: *dry, Force: *force, Trigger: "cli"}
		if *at != "" {
			t, err := time.Parse(time.RFC3339, *at)
			if err != nil {
				return die(fmt.Errorf("-at 必须是 RFC3339（例如 2026-11-21T08:30:00+08:00）: %w", err))
			}
			o.TriggerAt = t
		}
		res, err := report.Run(b.cfg, b.p, b.lg, k, o, scanwatch.LoadIgnoreIPSet(b.p.StateDir))
		if err != nil {
			return die(err)
		}
		if *stdout {
			fmt.Println(res.Markdown)
			return 0
		}
		if res.Skipped {
			printJSON(map[string]any{"skipped": true, "reason": res.SkipReason, "window": res.Window, "state": res.State})
			return 0
		}
		out := map[string]any{
			"kind": res.Kind, "window": res.Window, "subject": res.Subject,
			"send": res.Send, "state": res.State, "took": res.Took,
		}
		if *dry {
			out["markdown"] = res.Markdown
		}
		printJSON(out)
		if res.Send.Result == "error" {
			return 1
		}
		return 0

	case "set":
		fs, cp, root := newFS("report set")
		kind := fs.String("kind", "", "报告类型 daily|weekly|monthly")
		enable := fs.Bool("enable", false, "启用")
		disable := fs.Bool("disable", false, "停用")
		atFlag := fs.String("at", "", "发送时间（daily 08:30 / weekly MON 08:30 / monthly 1 08:30）")
		to := fs.String("to", "", "接收人（逗号分隔的邮箱）")
		chs := fs.String("channels", "", "投递通道 file,mail,webhook（省略保持原值）")
		subj := fs.String("subject", "", "主题前缀")
		names := fs.Bool("include-names", false, "报告里写出容器名/网桥名（默认脱敏）")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		b, err := loadBase(*cp, *root)
		if err != nil {
			return die(err)
		}
		if *kind == "" {
			return die(fmt.Errorf("-kind 必填（daily|weekly|monthly）"))
		}
		k, err := report.ParseKind(*kind)
		if err != nil {
			return die(err)
		}
		pp := report.PlanPath(b.p.StateDir)
		plan, err := report.Ensure(b.cfg, pp)
		if err != nil {
			return die(err)
		}
		s := plan.Get(k)
		if *enable && *disable {
			return die(fmt.Errorf("-enable 与 -disable 不能同时给"))
		}
		if fsSet(fs, "enable") {
			s.Enabled = *enable
		}
		if fsSet(fs, "disable") && *disable {
			s.Enabled = false
		}
		if *atFlag != "" {
			s.At = *atFlag
		}
		if fsSet(fs, "to") {
			rc, err := report.ParseRecipients(*to)
			if err != nil {
				return die(err)
			}
			s.Recipients = rc
		}
		if *chs != "" {
			var list []string
			for _, c := range strings.Split(*chs, ",") {
				if c = strings.TrimSpace(c); c != "" {
					list = append(list, c)
				}
			}
			s.Channels = list
		}
		if *subj != "" {
			s.Subject = *subj
		}
		if fsSet(fs, "include-names") {
			s.IncludeNames = *names
		}
		if err := report.Validate(k, s); err != nil {
			return die(err)
		}
		plan.Set(k, s)
		if err := report.Save(pp, plan); err != nil {
			return die(err)
		}
		b.lg.Append(audit.Entry{Actor: "cli", Action: "report.plan.update", Target: string(k),
			Result: "ok", Detail: map[string]any{
				"enabled": s.Enabled, "at": s.At, "recipients": len(s.Recipients),
				"channels": s.Channels, "include_names": s.IncludeNames,
			}})
		printJSON(map[string]any{
			"kind": k, "schedule": s, "warnings": report.Warnings(b.cfg, k, s),
			"effective": report.EffectiveRecipients(b.cfg, s), "plan_path": pp,
		})
		return 0
	}
	fmt.Fprintf(os.Stderr, "未知 report 子命令 %q\n", args[0])
	return 2
}

// fsSet 判断某个 flag 是否被显式传入（用于"只改给到的字段"）。
func fsSet(fs *flag.FlagSet, name string) bool {
	seen := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			seen = true
		}
	})
	return seen
}

// ---------- config（配置文件的最小外科手术） ----------

// cmdConfig 只做"往配置里加一个东西"这类安装/运维必需的原子操作。
//
// 为什么不让安装脚本用 sed/jq 改 config.json：JSON 拼错一个括号就是"服务起不来"，
// 而且没人知道是谁改坏的。这里用 map 解析-修改-原子写，未知字段（_comment 等）保留。
func cmdConfig(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: secops config show|allow-uid --uid N")
		return 2
	}
	switch args[0] {
	case "allow-uid":
		fs, cp, _ := newFS("config allow-uid")
		uid := fs.Int("uid", -1, "要加入 api.allow_uids 的 uid（secops-web 的运行账号）")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *uid < 0 {
			return die(fmt.Errorf("--uid 必填（例如 secops-web 的 uid：id -u secops）"))
		}
		if err := addAllowUID(*cp, *uid); err != nil {
			return die(err)
		}
		printJSON(map[string]any{"ok": true, "file": *cp, "uid": *uid})
		return 0

	case "show":
		fs, cp, _ := newFS("config show")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		b, err := os.ReadFile(*cp)
		if err != nil {
			return die(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			return die(fmt.Errorf("配置不是合法 JSON: %w", err))
		}
		// 只回显非敏感字段：密码类一律打码
		if n, ok := m["notify"].(map[string]any); ok {
			if _, has := n["smtp_password"]; has && n["smtp_password"] != "" {
				n["smtp_password"] = "***"
			}
		}
		printJSON(m)
		return 0
	}
	fmt.Fprintf(os.Stderr, "未知 config 子命令 %q\n", args[0])
	return 2
}

// addAllowUID 把 uid 追加进 api.allow_uids（幂等）。
func addAllowUID(path string, uid int) error {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("配置不存在 %s（先安装再改）", path)
		}
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("配置不是合法 JSON %s: %w", path, err)
	}
	api, ok := m["api"].(map[string]any)
	if !ok {
		api = map[string]any{}
		m["api"] = api
	}
	var list []any
	if v, ok := api["allow_uids"].([]any); ok {
		list = v
	}
	found := false
	for _, v := range list {
		if f, ok := v.(float64); ok && int(f) == uid {
			found = true
			break
		}
	}
	if found {
		// 已经在白名单里：一个字节都不改（避免每次安装都重写配置）
		return nil
	}
	list = append(list, float64(uid))
	api["allow_uids"] = list
	if _, ok := api["socket_mode"]; !ok {
		api["socket_mode"] = "0660"
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		return err
	}
	// 保持原文件 mode 不被 WriteFile 改掉（已有配置可能是 0600）
	if fi, err := os.Stat(path); err == nil {
		_ = os.Chmod(tmp, fi.Mode().Perm())
	}
	return os.Rename(tmp, path)
}
