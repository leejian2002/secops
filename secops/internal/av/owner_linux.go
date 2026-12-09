//go:build linux

package av

import (
	"os"
	"syscall"
)

// owner 返回文件属主（Linux 专用；其他平台见 owner_other.go）。
func owner(path string) (int, int) {
	st, err := os.Stat(path)
	if err != nil {
		return -1, -1
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid), int(s.Gid)
	}
	return -1, -1
}

func restoreOwner(path string, uid, gid int) {
	if uid < 0 || gid < 0 {
		return
	}
	_ = os.Chown(path, uid, gid)
}
