// Package pkgmgr 集中各发行版包管理器在 secopsd 受限能力集下的运行参数。
//
// 为什么需要这一层：secopsd.service 的 CapabilityBoundingSet 刻意不含
// CAP_SETUID/CAP_SETGID（守护进程自身不需要）。而 Debian/Ubuntu 的 apt 默认把
// 下载方法降权到 _apt 用户，能力集里没有 SETUID/SETGID 时必然失败：
//
//	E: Method gave invalid 400 URI Failure message: Failed to setgroups
//	E: Method http has died unexpectedly!
//
// 结果就是 apt-get update / install 以 exit status 100 结束（fail2ban 安装时踩过，
// ClamAV 一键安装又漏了一次）。安装命令本身已经以 root 执行，关掉这层沙箱即可，
// 不必为此给守护进程扩权。
//
// 其它家族（dnf/zypper/pacman/apk）没有这种"降权到专用沙箱用户"的机制，不需要
// 额外参数。以后新增任何 apt 调用请一律走这里的 AptUpdate/AptInstall/AptRemove，
// 不要再手写命令，避免下一次又漏。
package pkgmgr

// AptSandboxUser 关闭 apt 的降权沙箱（见包注释）。
const AptSandboxUser = "APT::Sandbox::User=root"

// AptUpdate 返回 debian 家族的软件源刷新命令。
func AptUpdate() []string {
	return []string{"apt-get", "update", "-o", AptSandboxUser}
}

// AptInstall 返回 debian 家族的安装命令（-y；非交互环境变量由调用方按需补）。
func AptInstall(pkgs ...string) []string {
	out := make([]string, 0, 5+len(pkgs))
	out = append(out, "apt-get", "install", "-y", "-o", AptSandboxUser)
	return append(out, pkgs...)
}

// AptRemove 返回 debian 家族的卸载命令（--purge）。
func AptRemove(pkgs ...string) []string {
	out := make([]string, 0, 6+len(pkgs))
	out = append(out, "apt-get", "remove", "--purge", "-y", "-o", AptSandboxUser)
	return append(out, pkgs...)
}
