package auth

// ensure.go：管理面启动前的账号文件自检。
//
// 真实故障：root 运行的 CLI/手工 `secops web` 把 users.json 写成 root:root 0600，
// 以 User=secops 运行的 secops-web 启动即 permission denied，systemd 反复重启刷日志。
//
// 这里的策略：
//   - 属主应跟随 users.json 所在目录（正常由 systemd StateDirectory 建成 secops）；
//   - 以 root 启动：能纠正就直接 chown + chmod 0600，只回一行说明；
//   - 以非 root 启动且属主不是自己：不尝试绕过，返回带命令的修复提示，让服务尽快
//     失败退出（systemd unit 配了 StartLimitBurst，不会无限重启）；
//   - 目录本身也不可访问时，同样给出一条可以直接粘贴执行的 chown/chmod。

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"secops/internal/own"
)

// EnsureUsersFile 检查账号文件与所在目录的属主/权限。
//
// euid/egid/chown 由调用方注入（cmdWeb 传 os.Geteuid/os.Getegid/os.Chown），
// 便于单测覆盖"能纠正"与"只能提示"两条分支。
//
// 返回值 note 是"已经做了什么"的说明（可为空）；error 表示需要人工处理。
func EnsureUsersFile(path string, euid, egid int, chown func(string, int, int) error) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("账号文件路径为空")
	}
	dir := filepath.Dir(path)
	di, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			// 尚未初始化：正常由 /setup 创建。非 root 且目录不存在时，/setup 必然失败，
			// 提前把命令给出来，避免用户在页面上反复试。
			if euid != 0 {
				return "", fmt.Errorf("账号目录 %s 不存在，当前进程 uid=%d 无法创建；请先执行：sudo install -d -m 0700 -o secops -g secops %s", dir, euid, dir)
			}
			return "", nil
		}
		return "", fmt.Errorf("账号目录 %s 不可访问（%v）；修复：sudo chown -R secops:secops %s && sudo chmod 700 %s", dir, err, dir, dir)
	}
	duid, dgid, oerr := own.Owner(dir)

	fi, err := os.Stat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("账号文件 %s 不可访问（%v）；修复：sudo chown -R %d:%d %s && sudo chmod 600 %s", path, err, euid, egid, dir, path)
		}
		// 文件还没创建：只要目录可写，/setup 就能正常落盘。
		if euid != 0 && !dirWritableBy(di, dir, duid, dgid, oerr, euid, egid) {
			return "", fmt.Errorf("账号目录 %s 对当前进程（uid=%d gid=%d）不可写，/setup 会失败；修复：sudo chown -R secops:secops %s && sudo chmod 700 %s", dir, euid, egid, dir, dir)
		}
		return "", nil
	}
	if oerr != nil || duid < 0 || dgid < 0 {
		// 非 Linux：没有属主概念，只校正权限位。
		if fi.Mode().Perm() != 0o600 {
			_ = os.Chmod(path, 0o600)
		}
		return "", nil
	}
	fuid, fgid, err := own.Owner(path)
	if err != nil || fuid < 0 {
		return "", nil
	}

	if euid == 0 {
		// root 能改属主：无条件把文件对齐到目录属主（幂等），
		// 保证之后非 root 的 secops-web 能读写。
		if err := chown(path, duid, dgid); err != nil {
			return "", fmt.Errorf("账号文件 %s 属主是 %d:%d，纠正为目录属主 %d:%d 失败（%v）；请手工执行：sudo chown %d:%d %s && sudo chmod 600 %s", path, fuid, fgid, duid, dgid, err, duid, dgid, path, path)
		}
		changed := fuid != duid || fgid != dgid
		if fi.Mode().Perm() != 0o600 {
			if err := os.Chmod(path, 0o600); err != nil {
				return "", fmt.Errorf("账号文件 %s 权限纠正失败（%v）；请手工执行：sudo chmod 600 %s", path, err, path)
			}
			changed = true
		}
		if duid == 0 && dgid == 0 {
			// 目录也是 root：无法判断该给哪个服务用户，只能给出可执行命令。
			return "", fmt.Errorf("账号目录 %s 属主是 root:root，以非 root 运行的 secops-web 会读不到；请执行：sudo chown -R secops:secops %s && sudo chmod 700 %s", dir, dir, dir)
		}
		if changed {
			return fmt.Sprintf("已纠正账号文件属主/权限：%s → %d:%d 0600（跟随目录 %s）", path, duid, dgid, dir), nil
		}
		return "", nil
	}

	// 非 root：属主必须是自己，否则读写都会失败；不做"偷偷提权"的尝试。
	if fuid != euid {
		return "", fmt.Errorf("账号文件 %s 属主是 uid %d，当前进程 uid %d 无法读写；修复：sudo chown %d:%d %s && sudo chmod 600 %s（或先以 root 启动一次，由程序自动纠正）", path, fuid, euid, euid, egid, path, path)
	}
	if fi.Mode().Perm() != 0o600 {
		_ = os.Chmod(path, 0o600)
	}
	return "", nil
}

// dirWritableBy 判断当前进程能否在目录里创建文件。
//
// 只做保守判断：属主读不到（非 Linux）或信息不全时返回 true，不阻断启动。
func dirWritableBy(di os.FileInfo, dir string, duid, dgid int, oerr error, euid, egid int) bool {
	if oerr != nil || duid < 0 || dgid < 0 {
		return true
	}
	mode := di.Mode().Perm()
	switch {
	case duid == euid:
		return mode&0o200 != 0
	case dgid == egid:
		return mode&0o020 != 0
	default:
		return mode&0o002 != 0
	}
}
