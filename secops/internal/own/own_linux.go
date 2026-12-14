//go:build linux

package own

import (
	"fmt"
	"os"
	"syscall"
)

// Owner 返回文件/目录的属主与属组（Linux）。
func Owner(path string) (int, int, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return -1, -1, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, -1, fmt.Errorf("无法读取 %s 的属主信息", path)
	}
	return int(st.Uid), int(st.Gid), nil
}

// Chown 修改属主/属组（Linux）。
func Chown(path string, uid, gid int) error {
	return os.Chown(path, uid, gid)
}
