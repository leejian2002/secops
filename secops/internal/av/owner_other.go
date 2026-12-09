//go:build !linux

package av

// 非 Linux 平台（仅用于本机开发/单测）：不处理属主。
func owner(path string) (int, int) { return -1, -1 }

func restoreOwner(path string, uid, gid int) {}
