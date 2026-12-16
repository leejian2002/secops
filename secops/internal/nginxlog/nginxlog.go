// Package nginxlog 在部署/安装时把 secops 需要的 nginx 访问日志配置接上。
//
// 背景：scanwatch（可疑扫描）与 fail2ban 的 nginx-secops-* 规则都读
// /var/log/nginx/access.secops.log，而这份日志只能由 nginx 的 log_format +
// access_log 产出。过去要用户照着 deploy/nginx/secops-anti-scan.conf 手工拼配置，
// 漏一步就是"开关开了也没有数据源"。这里把这一步并进安装流程，且只做"加日志"：
//
//   - log_format 属 http 上下文 → 单独写一个 conf.d/*.conf 片段；
//   - access_log 在 http 层追加一份，给"没有自己写 access_log 的 server"兜底；
//     已经自己写了 access_log 的 server，就地追加一份，两份日志并行写；
//   - 绝不覆盖/删除现有 access_log，也不加 limit_req 这类会改变行为的指令；
//   - 改前备份，nginx -t 通过才 reload，校验失败回滚到原状；
//   - 没有 nginx 就跳过并说明原因，不自动安装 nginx。
package nginxlog

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Options 控制一次接入。
type Options struct {
	ConfPath   string // nginx 主配置，默认 /etc/nginx/nginx.conf
	LogPath    string // secops 日志路径，默认 /var/log/nginx/access.secops.log
	FormatName string // log_format 名，默认 secops
	// TrapLogPath 是蜜罐 location 单独写的日志，默认 /var/log/nginx/secops-trap.log。
	TrapLogPath string
	// NoTrap 为 true 时不注入蜜罐 location（只想要访问日志的场景）。
	NoTrap bool
	// LogrotateDir 是 logrotate 片段目录，默认 /etc/logrotate.d；置 "-" 表示不写。
	LogrotateDir string
	DryRun       bool   // 只算计划，不写文件
	NoReload     bool   // 只写配置并校验，不 reload
	NginxBin     string // 测试注入；空=自动探测
}

func (o Options) withDefaults() Options {
	if o.ConfPath == "" {
		o.ConfPath = DefaultConfPath
	}
	if o.LogPath == "" {
		o.LogPath = DefaultLogPath
	}
	if o.FormatName == "" {
		o.FormatName = DefaultFormatName
	}
	if o.TrapLogPath == "" {
		o.TrapLogPath = DefaultTrapLogPath
	}
	if o.LogrotateDir == "" {
		o.LogrotateDir = DefaultLogrotateDir
	}
	return o
}

// Result 是一次接入的结果（CLI 直接打印）。
type Result struct {
	Status         string   `json:"status"` // applied|unchanged|dry-run|skipped|failed
	Reason         string   `json:"reason,omitempty"`
	Nginx          string   `json:"nginx,omitempty"`
	Running        bool     `json:"running"`
	LogPath        string   `json:"log_path"`
	ConfFile       string   `json:"conf_file,omitempty"`
	ConfFileAction string   `json:"conf_file_action,omitempty"`
	FormatExisting bool     `json:"format_existing"`
	ServerFiles    []string `json:"server_files,omitempty"`
	Backups        []string `json:"backups,omitempty"`
	Validated      bool     `json:"validated"`
	Reloaded       bool     `json:"reloaded"`
	Warnings       []string `json:"warnings,omitempty"`
	CheckOutput    string   `json:"check_output,omitempty"`

	// 蜜罐（nginx-secops-trap）相关：location 注入到哪里、日志文件是否已提前建好。
	TrapLogPath    string   `json:"trap_log_path,omitempty"`
	TrapLogCreated bool     `json:"trap_log_created"`
	TrapServers    int      `json:"trap_servers"`
	TrapFiles      []string `json:"trap_files,omitempty"`
	LogrotateFile  string   `json:"logrotate_file,omitempty"`
	LogrotateState string   `json:"logrotate_state,omitempty"` // created|updated|none|skipped
}

// Apply 探测 nginx、算计划、落盘、校验、reload；失败回滚。
func Apply(o Options) (Result, error) {
	o = o.withDefaults()
	res := Result{Status: "skipped", LogPath: o.LogPath, TrapLogPath: o.TrapLogPath}

	bin := o.NginxBin
	if bin == "" {
		bin = findNginx()
	}
	if bin == "" {
		res.Reason = "本机没有 nginx（PATH 与 /usr/sbin/nginx 都找不到），跳过 nginx 日志接入（不自动安装 nginx）"
		return res, nil
	}
	res.Nginx = bin
	if st, err := os.Stat(o.ConfPath); err != nil || st.IsDir() {
		res.Reason = fmt.Sprintf("找不到 nginx 主配置 %s，跳过（不猜路径）", o.ConfPath)
		return res, nil
	}
	res.Running = nginxRunning()

	// 先确认"现在的配置本来就能过 nginx -t"，否则改完之后分不清是谁的责任。
	if out, err := nginxCheck(bin, o.ConfPath); err != nil {
		res.Status = "failed"
		res.CheckOutput = out
		return res, fmt.Errorf("当前 nginx 配置本身没通过 nginx -t，先修好再接入：%s", firstLine(out))
	}

	l, err := analyzeLayout(o.ConfPath, o.LogPath)
	if err != nil {
		res.Status = "failed"
		return res, err
	}
	changes, info, err := planChanges(l, o)
	res.ConfFile = info.ConfFile
	res.ConfFileAction = info.ConfFileAction
	res.FormatExisting = info.FormatExisting
	res.ServerFiles = info.ServerFiles
	res.Warnings = info.Warnings
	res.TrapServers = info.TrapServers
	res.TrapFiles = info.TrapFiles
	if err != nil {
		res.Status = "failed"
		return res, err
	}
	if len(changes) == 0 {
		res.Status = "unchanged"
		res.Validated = true
		res.ConfFileAction = "none"
		// 重复部署：配置已等价，但日志文件/logrotate 可能被删过，仍要补齐
		// （fail2ban 的 logpath 不存在会直接启动失败）。
		ensureArtifacts(o, &res)
		return res, nil
	}
	if o.DryRun {
		res.Status = "dry-run"
		return res, nil
	}

	backups, err := writeChanges(changes)
	res.Backups = backups
	if err != nil {
		restoreChanges(changes)
		res.Status = "failed"
		return res, err
	}

	if out, err := nginxCheck(bin, o.ConfPath); err != nil {
		restoreChanges(changes)
		res.Status = "failed"
		res.CheckOutput = out
		return res, fmt.Errorf("改完 nginx -t 不通过，已回滚到原状：%s", firstLine(out))
	}
	res.Validated = true
	// 配置已验证：先把蜜罐日志文件与 logrotate 片段备好，再 reload。
	// 顺序很重要——jail 的 logpath 不存在时 fail2ban 启动会失败。
	ensureArtifacts(o, &res)

	if res.Running && !o.NoReload {
		if err := nginxReload(bin); err != nil {
			restoreChanges(changes)
			res.Status = "failed"
			return res, fmt.Errorf("nginx -t 通过但 reload 失败，已回滚到原状：%v", err)
		}
		res.Reloaded = true
	}
	if d := filepath.Dir(o.LogPath); !dirExists(d) {
		res.Warnings = append(res.Warnings, fmt.Sprintf("日志目录 %s 不存在：nginx 建不出日志文件，请先建目录", d))
	}
	res.Status = "applied"
	return res, nil
}

// ensureArtifacts 保证"蜜罐日志文件已经存在"和"logrotate 片段在位"。
//
// 两件事都必须与配置改动分开做：它们不改 nginx 配置，但日志文件缺失会让
// fail2ban 起不来（logpath 不存在），因此要在启用 jail 之前就完成。
func ensureArtifacts(o Options, res *Result) {
	if res.TrapServers > 0 {
		created, err := ensureLogFile(o.TrapLogPath)
		if err != nil {
			res.Warnings = append(res.Warnings,
				fmt.Sprintf("蜜罐日志 %s 预建失败：%v（fail2ban 的 nginx-secops-trap 会因 logpath 不存在而启动失败）", o.TrapLogPath, err))
		} else {
			res.TrapLogCreated = created
		}
	}
	state, file, err := ensureLogrotate(o.LogrotateDir, o.LogPath, o.TrapLogPath)
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("logrotate 配置未写入：%v", err))
		return
	}
	res.LogrotateFile, res.LogrotateState = file, state
}

// ---------- 文件改动 ----------

// writeChanges 先备份再落盘；任何一步失败都返回已完成的备份列表。
func writeChanges(changes []fileChange) ([]string, error) {
	var backups []string
	for _, c := range changes {
		if c.Existed {
			b, err := backupFile(c.Path)
			if err != nil {
				return backups, err
			}
			backups = append(backups, b)
		}
		if c.Delete {
			if err := os.Remove(c.Path); err != nil && !os.IsNotExist(err) {
				return backups, fmt.Errorf("删除 %s 失败：%w", c.Path, err)
			}
			continue
		}
		mode := os.FileMode(0644)
		if st, err := os.Stat(c.Path); err == nil {
			mode = st.Mode().Perm()
		}
		if err := os.WriteFile(c.Path, c.New, mode); err != nil {
			return backups, fmt.Errorf("写 %s 失败：%w", c.Path, err)
		}
	}
	return backups, nil
}

// backupFile 把原文件复制成同目录下的点文件并返回路径。
//
// 刻意用 "." 开头：nginx 的 include 通配符（conf.d/*.conf、sites-enabled/*）不匹配
// 点文件，备份放在旁边也不会被当成配置加载（否则 nginx -t 会因为重复 server 失败）。
func backupFile(path string) (string, error) {
	old, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("备份前读取 %s 失败：%w", path, err)
	}
	dst := filepath.Join(filepath.Dir(path), fmt.Sprintf(".secops-bak-%d-%s", time.Now().Unix(), filepath.Base(path)))
	if err := os.WriteFile(dst, old, 0600); err != nil {
		return "", fmt.Errorf("备份 %s 失败：%w", path, err)
	}
	return dst, nil
}

// restoreChanges 把改动全部还原（新建的删掉，改过的写回原文）。
func restoreChanges(changes []fileChange) {
	for i := len(changes) - 1; i >= 0; i-- {
		c := changes[i]
		if !c.Existed {
			_ = os.Remove(c.Path)
			continue
		}
		mode := os.FileMode(0644)
		if st, err := os.Stat(c.Path); err == nil {
			mode = st.Mode().Perm()
		}
		_ = os.WriteFile(c.Path, c.Old, mode)
	}
}

// ---------- 环境探测 ----------

// findNginx 找 nginx 可执行文件；找不到说明本机没装 nginx。
func findNginx() string {
	if p, err := exec.LookPath("nginx"); err == nil {
		return p
	}
	for _, p := range []string{"/usr/sbin/nginx", "/usr/local/nginx/sbin/nginx", "/sbin/nginx"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

// nginxRunning 判断 nginx 是否在跑：优先 systemd，其次 pgrep。
func nginxRunning() bool {
	if err := exec.Command("systemctl", "is-active", "--quiet", "nginx").Run(); err == nil {
		return true
	}
	return exec.Command("pgrep", "-x", "nginx").Run() == nil
}

// nginxCheck 跑 nginx -t（用真实主配置，避免 -c 与运行中的配置不一致）。
func nginxCheck(bin, confPath string) (string, error) {
	out, err := exec.Command(bin, "-t", "-c", confPath).CombinedOutput() // #nosec G204 — bin/conf 均来自本机可信来源
	return strings.TrimSpace(string(out)), err
}

// nginxReload 优先走 systemctl（能拿到服务状态），退化为 nginx -s reload。
func nginxReload(bin string) error {
	if err := exec.Command("systemctl", "reload", "nginx").Run(); err == nil {
		return nil
	}
	out, err := exec.Command(bin, "-s", "reload").CombinedOutput() // #nosec G204
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func dirExists(dir string) bool {
	st, err := os.Stat(dir)
	return err == nil && st.IsDir()
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "（nginx -t 无输出）"
	}
	return s
}

// Snippet 是"自动接入失败时"给人看的可复制配置（与自动写入的内容同源）。
func Snippet(logPath, formatName string) string {
	if logPath == "" {
		logPath = DefaultLogPath
	}
	if formatName == "" {
		formatName = DefaultFormatName
	}
	return fmt.Sprintf(`# http { } 内（可单独放 /etc/nginx/conf.d/secops-access-log.conf）
log_format %s '%s';
access_log %s %s;

# 站点 server { } 内：如果该 server 自己写了 access_log，再加这些让两份日志并行
# access_log %s %s;
# 蜜罐禁区（命中即 404 并单独记日志；nginx-secops-trap 默认开启，访问一次封 30 天）
# location ~ %s {
#     access_log %s %s;
#     return 404;
# }`, formatName, LogFormatFields, logPath, formatName, logPath, formatName,
		TrapLocationPattern, DefaultTrapLogPath, formatName)
}
