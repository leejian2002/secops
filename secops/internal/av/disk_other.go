//go:build !linux

package av

import "fmt"

// freeBytesAt 在非 Linux 平台不可用（源码安装只面向 Linux）。
func freeBytesAt(path string) (int64, error) {
	return 0, fmt.Errorf("无法在非 Linux 平台探测 %s 的可用空间", path)
}
