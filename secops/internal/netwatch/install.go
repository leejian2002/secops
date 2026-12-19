package netwatch

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"secops/internal/config"
)

// 安装相关默认路径与常量。
const (
	// DefaultConntrackPath 是 conntrack 采样文件。
	DefaultConntrackPath = "/proc/net/nf_conntrack"
	// DefaultNftLogDir 是 nft 日志目录。
	DefaultNftLogDir = "/var/log/netfilter"
	// DefaultNftLogPath 是 nft 日志文件（netwatch nft-log 数据源默认读它）。
	DefaultNftLogPath = "/var/log/netfilter/nft.log"
	// DefaultRsyslogConf 是 rsyslog 片段路径，把 nft 内核日志路由到 nft.log。
	DefaultRsyslogConf = "/etc/rsyslog.d/30-secops-netwatch.conf"
	// DefaultNftTable 是 nft 表名。
	DefaultNftTable = "secops_netwatch"
	// NftLogPrefix 是 nft log 语句写入内核日志的前缀，rsyslog 据此路由。
	NftLogPrefix = "secops-netwatch"
)

// Options 是 netwatch 安装选项。
type Options struct {
	ConfigPath    string // config.json 路径
	StateDir      string // 运行时设置目录（同步 runtime-settings.json 用）
	ConntrackPath string // conntrack 采样文件（空则默认）
	NftLogDir     string // nft 日志目录（空则默认）
	NftLogPath    string // nft 日志文件（空则默认）
	RsyslogConf   string // rsyslog 片段路径（空则默认）
	NftTable      string // nft 表名（空则默认）
	DryRun        bool   // 只打印将做的改动，不写文件、不执行命令
	NoReload      bool   // 写配置但不 reload rsyslog / 不重载 nft
}

// Result 是安装结果。
type Result struct {
	Status   string   // applied / unchanged / skipped / dry-run
	Source   string   // conntrack / nft-log
	Actions  []string // 实际做了哪些改动（人类可读）
	Backups  []string // 备份的文件
	Warnings []string
}

// Apply 自动探测数据源并完成 netwatch 的系统侧配置，幂等。
//
// 流程：
//  1. 探测 conntrack：/proc/net/nf_conntrack 可读则用 conntrack 数据源，
//     只需写 config.json，无需系统侧配置。
//  2. conntrack 不可用（云厂商定制内核常见）则用 nft-log 数据源：
//     建日志目录/文件、写 rsyslog 路由、建 nft 表与 log 规则、reload rsyslog。
//  3. 写 config.json 的 netwatch 段：Enabled=true、Source、路径、阈值。
//
// 幂等：重复执行只补缺失项，已配置的跳过；nft 表已存在则不重建。
func Apply(opts Options) (Result, error) {
	res := Result{Actions: []string{}}
	if opts.ConntrackPath == "" {
		opts.ConntrackPath = DefaultConntrackPath
	}
	if opts.NftLogDir == "" {
		opts.NftLogDir = DefaultNftLogDir
	}
	if opts.NftLogPath == "" {
		opts.NftLogPath = DefaultNftLogPath
	}
	if opts.RsyslogConf == "" {
		opts.RsyslogConf = DefaultRsyslogConf
	}
	if opts.NftTable == "" {
		opts.NftTable = DefaultNftTable
	}
	if opts.ConfigPath == "" {
		return res, fmt.Errorf("config path 必填")
	}

	// 1. 探测 conntrack
	if conntrackAvailable(opts.ConntrackPath) {
		res.Source = "conntrack"
		res.Actions = append(res.Actions, "conntrack 可用，使用 conntrack 数据源（无需系统侧配置）")
	} else {
		res.Source = "nft-log"
		res.Actions = append(res.Actions, fmt.Sprintf("conntrack 不可用（%s 不存在或不可读），使用 nft-log 数据源", opts.ConntrackPath))
		if err := applyNftLog(opts, &res); err != nil {
			return res, err
		}
	}

	// 2. 写 config.json
	if err := applyConfig(opts, res.Source, &res); err != nil {
		return res, err
	}

	// 2.1 同步运行时设置文件（runtime-settings.json 优先级高于 config.json，
	// 不同步的话 daemon 启动时会被运行时设置的旧 source 覆盖）。
	if err := applyRuntimeSettings(opts, res.Source, &res); err != nil {
		return res, err
	}

	if opts.DryRun {
		res.Status = "dry-run"
	} else {
		res.Status = "applied"
	}
	return res, nil
}

// conntrackAvailable 检查 conntrack proc 文件是否存在且可读。
func conntrackAvailable(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return true
}

// applyNftLog 完成 nft-log 数据源的系统侧配置：日志目录/文件、rsyslog 路由、nft 表与 log 规则。
func applyNftLog(opts Options, res *Result) error {
	// 1. 日志目录与空文件
	if opts.DryRun {
		res.Actions = append(res.Actions, "将创建日志目录与空文件 "+opts.NftLogPath)
	} else {
		if err := os.MkdirAll(opts.NftLogDir, 0o750); err != nil {
			return fmt.Errorf("创建日志目录 %s: %w", opts.NftLogDir, err)
		}
		// 文件不存在才建空文件，避免截断已有日志
		if _, err := os.Stat(opts.NftLogPath); os.IsNotExist(err) {
			if err := os.WriteFile(opts.NftLogPath, nil, 0o640); err != nil {
				return fmt.Errorf("创建日志文件 %s: %w", opts.NftLogPath, err)
			}
			res.Actions = append(res.Actions, "已创建空日志文件 "+opts.NftLogPath)
		}
		// rsyslog 降权到 syslog 用户后才能写，预建文件属主需对齐，
		// 否则 omfile 挂起（内核日志到不了文件）。
		if out, err := exec.Command("chown", "syslog:adm", opts.NftLogPath).CombinedOutput(); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("chown %s syslog:adm 失败（rsyslog 可能无法写入）: %v %s",
				opts.NftLogPath, err, string(out)))
		} else {
			res.Actions = append(res.Actions, "已设置日志文件属主 syslog:adm（rsyslog 可写）")
		}
	}

	// 2. rsyslog 路由规则
	rule := fmt.Sprintf("# secops netwatch: 把 nft 内核日志（前缀 %s）路由到专用文件\n:msg, contains, %q %s\n& stop\n",
		NftLogPrefix, NftLogPrefix, opts.NftLogPath)
	if opts.DryRun {
		res.Actions = append(res.Actions, "将写入 rsyslog 片段 "+opts.RsyslogConf)
	} else {
		changed, err := writeIfChanged(opts.RsyslogConf, []byte(rule), 0o644, res)
		if err != nil {
			return fmt.Errorf("写 rsyslog 片段: %w", err)
		}
		if !changed {
			res.Actions = append(res.Actions, "rsyslog 片段已存在且等价，跳过 "+opts.RsyslogConf)
		}
	}

	// 3. nft 表与 log 规则
	if err := applyNftTable(opts, res); err != nil {
		return err
	}

	// 4. reload rsyslog（nft 规则即时生效，无需 reload）
	if !opts.DryRun && !opts.NoReload {
		if _, err := exec.Command("systemctl", "reload", "rsyslog").CombinedOutput(); err != nil {
			// reload 不适用则 restart
			if out2, err2 := exec.Command("systemctl", "restart", "rsyslog").CombinedOutput(); err2 != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("rsyslog reload/restart 失败: reload=%v restart=%v %s", err, err2, string(out2)))
			} else {
				res.Actions = append(res.Actions, "已 restart rsyslog")
			}
		} else {
			res.Actions = append(res.Actions, "已 reload rsyslog")
		}
	} else if !opts.DryRun {
		res.Actions = append(res.Actions, "按要求未 reload rsyslog（--no-reload）")
	}
	return nil
}

// applyNftTable 创建 nft 表/链与 log 规则，幂等。
func applyNftTable(opts Options, res *Result) error {
	// 检查表是否已存在
	tableExists := nftTableExists(opts.NftTable)
	if opts.DryRun {
		res.Actions = append(res.Actions, fmt.Sprintf("将创建 nft 表 %s（含 input 链 log 规则）", opts.NftTable))
		return nil
	}
	if tableExists {
		// 表已存在：确保 log 规则在（幂等补规则）
		if err := ensureNftLogRule(opts, res); err != nil {
			return err
		}
		return nil
	}
	// 建表：链 + log 规则
	cmds := [][]string{
		{"nft", "add", "table", "inet", opts.NftTable},
		{"nft", "add", "chain", "inet", opts.NftTable, "input",
			"{ type filter hook input priority 0; policy accept; }"},
		// 记录所有 TCP 目标端口连接，供端口扫描判定
		{"nft", "add", "rule", "inet", opts.NftTable, "input",
			"tcp", "dport", "0-65535", "log", "prefix", NftLogPrefix + " "},
	}
	for _, c := range cmds {
		out, err := exec.Command(c[0], c[1:]...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("执行 %s: %w: %s", strings.Join(c, " "), err, string(out))
		}
	}
	res.Actions = append(res.Actions, fmt.Sprintf("已创建 nft 表 %s（input 链记录 TCP 连接日志）", opts.NftTable))
	return nil
}

// ensureNftLogRule 表已存在时，检查 log 规则是否在，缺失则补。
func ensureNftLogRule(opts Options, res *Result) error {
	out, err := exec.Command("nft", "list", "table", "inet", opts.NftTable).CombinedOutput()
	if err != nil {
		return fmt.Errorf("列出 nft 表 %s: %w: %s", opts.NftTable, err, string(out))
	}
	if strings.Contains(string(out), NftLogPrefix) {
		res.Actions = append(res.Actions, "nft 表已有 log 规则，跳过")
		return nil
	}
	cmd := []string{"nft", "add", "rule", "inet", opts.NftTable, "input",
		"tcp", "dport", "0-65535", "log", "prefix", NftLogPrefix + " "}
	if out, err := exec.Command(cmd[0], cmd[1:]...).CombinedOutput(); err != nil {
		return fmt.Errorf("补 nft log 规则: %w: %s", err, string(out))
	}
	res.Actions = append(res.Actions, "已补 nft log 规则（表已存在但规则缺失）")
	return nil
}

// nftTableExists 检查 nft 表是否存在。
func nftTableExists(name string) bool {
	out, err := exec.Command("nft", "list", "table", "inet", name).CombinedOutput()
	return err == nil && strings.Contains(string(out), "table")
}

// applyConfig 把 netwatch 段写入 config.json，幂等（保留已有配置，只设启用与数据源）。
func applyConfig(opts Options, source string, res *Result) error {
	b, err := os.ReadFile(opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("读配置 %s: %w", opts.ConfigPath, err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("配置不是合法 JSON %s: %w", opts.ConfigPath, err)
	}
	nw, ok := m["netwatch"].(map[string]any)
	if !ok {
		nw = map[string]any{}
		m["netwatch"] = nw
	}
	// 记录原始状态，判断是否需要落盘
	prevEnabled, _ := nw["enabled"].(bool)
	prevSource, _ := nw["source"].(string)

	// 已有值优先保留，只补默认/启用
	setIfAbsent := func(key string, val any) {
		if _, has := nw[key]; !has {
			nw[key] = val
		}
	}
	nw["enabled"] = true
	nw["source"] = source
	if source == "nft-log" {
		setIfAbsent("nft_log_path", opts.NftLogPath)
		setIfAbsent("read_gzip", true)
	}
	setIfAbsent("conntrack_path", DefaultConntrackPath)
	setIfAbsent("poll_seconds", 10)
	setIfAbsent("window_seconds", 300)
	setIfAbsent("min_ports", 20)
	setIfAbsent("min_conns", 30)
	setIfAbsent("proto", "tcp")
	setIfAbsent("cooldown_minutes", 30)
	setIfAbsent("rdns", false)

	// 检查是否真的变了（enabled 之前 false 或 source 不一致才重写）
	if opts.DryRun {
		res.Actions = append(res.Actions, "将写 config.json netwatch 段（enabled=true, source="+source+"）")
		return nil
	}
	if !prevEnabled || prevSource != source {
		// 需要落盘
		out, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return err
		}
		tmp := opts.ConfigPath + ".tmp"
		if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
			return err
		}
		// 保持原文件 mode
		if fi, err := os.Stat(opts.ConfigPath); err == nil {
			_ = os.Chmod(tmp, fi.Mode().Perm())
		}
		if err := os.Rename(tmp, opts.ConfigPath); err != nil {
			return err
		}
		res.Actions = append(res.Actions, "已写 config.json netwatch 段（enabled=true, source="+source+"）")
	} else {
		res.Actions = append(res.Actions, "config.json netwatch 已启用，跳过")
	}
	return nil
}

// applyRuntimeSettings 同步运行时设置文件（runtime-settings.json）的 netwatch 段。
//
// 运行时设置优先级高于 config.json：daemon 启动时 ApplyRuntimeSettings 会用
// runtime-settings.json 里的覆盖值覆盖 config.json。若只写 config.json 不同步
// 这里，旧 source（如 conntrack）会把 install 写入的 nft-log 覆盖回去。
func applyRuntimeSettings(opts Options, source string, res *Result) error {
	if opts.StateDir == "" {
		return nil
	}
	r, err := config.LoadRuntimeSettings(opts.StateDir)
	if err != nil {
		// 文件不存在不算错（首次部署还没运行时设置），跳过同步
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("读运行时设置: %w", err)
	}
	// 直接修改 r.NetWatch（值类型），避免局部副本导致修改不生效
	if r.NetWatch.Enabled == nil || !*r.NetWatch.Enabled {
		en := true
		r.NetWatch.Enabled = &en
	}
	if r.NetWatch.Source == nil || *r.NetWatch.Source != source {
		src := source
		r.NetWatch.Source = &src
	}
	// 数据源相关路径也对齐，避免运行时设置与 install 不一致
	if source == "nft-log" {
		if r.NetWatch.NftLogPath == nil || *r.NetWatch.NftLogPath != opts.NftLogPath {
			p := opts.NftLogPath
			r.NetWatch.NftLogPath = &p
		}
	}
	if opts.DryRun {
		res.Actions = append(res.Actions, "将同步 runtime-settings.json netwatch 段（source="+source+"）")
		return nil
	}
	if err := r.Save(opts.StateDir); err != nil {
		return fmt.Errorf("写运行时设置: %w", err)
	}
	res.Actions = append(res.Actions, "已同步 runtime-settings.json netwatch 段（source="+source+"）")
	return nil
}

// writeIfChanged 内容不同才写，返回是否发生变化。
func writeIfChanged(path string, data []byte, mode os.FileMode, res *Result) (bool, error) {
	if _, err := os.Stat(path); err == nil {
		cur, err := os.ReadFile(path)
		if err == nil && string(cur) == string(data) {
			return false, nil
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return false, err
	}
	res.Actions = append(res.Actions, "已写入 "+path)
	return true, nil
}

// LogPath 返回 netwatch 默认日志文件路径（供 CLI 默认值用）。
func LogPath() string { return filepath.Clean(DefaultNftLogPath) }
