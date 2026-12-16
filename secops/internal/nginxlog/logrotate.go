// logrotate.go 负责 nginx 日志的"轮转 + 让 nginx 重开文件"两件配套事：
//
//   - access.secops.log / secops-trap.log 都是 nginx 长期追加写的文件，没有 logrotate
//     会无限增长（蜜罐日志还会被扫描器刷）；
//   - 轮转后必须让 nginx 重新打开文件（kill -USR1），否则它会继续写已被改名的旧 inode，
//     新文件一直是空的，fail2ban/scanwatch 看起来就"突然没数据了"。
//
// 片段单独放一个文件（不碰发行版的 /etc/logrotate.d/nginx），重复部署按内容比对，幂等。
package nginxlog

import (
	"fmt"
	"os"
	"path/filepath"
)

// DefaultLogrotateDir 是主流发行版的 logrotate 片段目录。
const DefaultLogrotateDir = "/etc/logrotate.d"

// logrotateFileName 固定名字：既方便幂等，也方便用户一眼看出这是 secops 写的。
const logrotateFileName = "secops-nginx"

// ensureLogFile 保证日志文件在"启用 fail2ban 之前"就存在。
//
// nginx 只在第一次写入时才创建日志文件，而 fail2ban 的 logpath 不存在时会拒绝启动；
// 所以这里提前建一个空文件（不截断已有内容）。属主 root、0640：nginx master 以 root
// 打开文件写入，fail2ban 与 secopsd 也都以 root 读取，因此不需要额外加组。
func ensureLogFile(path string) (bool, error) {
	if st, err := os.Stat(path); err == nil {
		if st.IsDir() {
			return false, fmt.Errorf("%s 是目录，不能当日志文件", path)
		}
		return false, nil
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("读 %s 失败：%w", path, err)
	}
	dir := filepath.Dir(path)
	if !dirExists(dir) {
		return false, fmt.Errorf("目录 %s 不存在", dir)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640) // #nosec G304 — 路径来自本机配置
	if err != nil {
		return false, fmt.Errorf("建 %s 失败：%w", path, err)
	}
	return true, f.Close()
}

// ensureLogrotate 写 logrotate 片段（内容相同则不落盘），返回动作与文件路径。
func ensureLogrotate(dir, accessLog, trapLog string) (string, string, error) {
	if dir == "" || dir == "-" {
		return "skipped", "", nil
	}
	if !dirExists(dir) {
		return "skipped", "", fmt.Errorf("目录 %s 不存在（本机没有 logrotate？）", dir)
	}
	file := filepath.Join(dir, logrotateFileName)
	desired := logrotateConf(accessLog, trapLog)
	old, err := os.ReadFile(file)
	switch {
	case err == nil && string(old) == desired:
		return "none", file, nil
	case err == nil:
		if err := os.WriteFile(file, []byte(desired), 0o644); err != nil {
			return "", file, fmt.Errorf("更新 %s 失败：%w", file, err)
		}
		return "updated", file, nil
	case os.IsNotExist(err):
		if err := os.WriteFile(file, []byte(desired), 0o644); err != nil {
			return "", file, fmt.Errorf("新建 %s 失败：%w", file, err)
		}
		return "created", file, nil
	default:
		return "", file, fmt.Errorf("读 %s 失败：%w", file, err)
	}
}

// logrotateConf 生成片段内容：两份日志一起轮转，转完 kill -USR1 让 nginx 重开文件。
func logrotateConf(accessLog, trapLog string) string {
	return `# secops-managed：由 secops 安装/部署自动生成，重复部署会按需重写，请勿手工编辑
# 覆盖 secops 的 nginx 日志；轮转后 kill -USR1 让 nginx 重新打开文件，
# 否则它会继续写已改名的旧 inode，新文件一直为空（fail2ban/scanwatch 会表现为"突然没数据"）。
` + accessLog + ` ` + trapLog + ` {
    daily
    rotate 14
    missingok
    notifempty
    compress
    delaycompress
    create 0640 root root
    sharedscripts
    postrotate
        # nginx 没在跑就跳过（容器/未启动时轮转不应报错）
        if [ -s /run/nginx.pid ]; then kill -USR1 "$(cat /run/nginx.pid)" 2>/dev/null || true; fi
    endscript
}
`
}
