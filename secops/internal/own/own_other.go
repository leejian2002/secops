//go:build !linux

package own

import "os"

// Owner 在非 Linux 平台返回 -1（表示"没有属主概念"，调用方据此跳过检查）。
func Owner(path string) (int, int, error) {
	if _, err := os.Stat(path); err != nil {
		return -1, -1, err
	}
	return -1, -1, nil
}

// Chown 在非 Linux 平台不支持，返回 ErrUnsupported。
func Chown(path string, uid, gid int) error {
	return ErrUnsupported
}
