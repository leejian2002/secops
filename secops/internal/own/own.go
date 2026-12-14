// Package own 统一"数据目录里文件的属主"规则。
//
// 背景（真实故障）：/var/lib/secops 由 install.sh 建为 root:secops 0750，
// secops-web 以 User=secops 运行；root 运行的 CLI / 手工启动的 `secops web`
// 直接写 /var/lib/secops/web/users.json 时，文件属主变成 root:root 0600，
// 之后非 root 的管理面读不到（permission denied），systemd 反复重启刷日志。
//
// 规则：写数据目录里的文件时，属主跟随"所在目录"，而不是跟随调用者 uid。
// root 写账号/运行期设置时把文件 chown 到目录属主；非 root 写自己的目录本来就是对的。
package own

import (
	"errors"
	"os"
	"path/filepath"
)

// ErrUnsupported 表示当前平台不支持属主操作（非 Linux）。
var ErrUnsupported = errors.New("当前平台不支持文件属主操作")

// WriteFileAtomic 在 path 所在目录写临时文件 → 设权限 → 属主跟随目录 →
// fsync → rename，保证不会留下半截文件，且属主不跟随调用者 uid。
//
// chown 是"尽力而为"：非 root 且目录属主不是自己时通常没权限，此时保留默认属主
// 并继续。真正的兜底是启动自检（auth.EnsureUsersFile）：能纠正就纠正，
// 不能纠正就给出可执行的修复命令并退出。
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = ChownToDirOwner(name)
	return os.Rename(name, path)
}

// ChownToDirOwner 把 path 的属主改成其所在目录的属主。
//
// 目录属主读不到（非 Linux）时返回 nil，不做任何事。
func ChownToDirOwner(path string) error {
	uid, gid, err := Owner(filepath.Dir(path))
	if err != nil {
		return err
	}
	if uid < 0 || gid < 0 {
		return nil
	}
	return Chown(path, uid, gid)
}
