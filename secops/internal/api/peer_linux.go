//go:build linux

package api

import (
	"net"
	"syscall"
)

// peerUID 通过 SO_PEERCRED 取对端 uid，这是 unix socket 上唯一可信的身份来源
// （不依赖任何客户端自报的头）。
func peerUID(c net.Conn) (int, bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var uid int
	var got bool
	_ = raw.Control(func(fd uintptr) {
		cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err != nil {
			return
		}
		uid = int(cred.Uid)
		got = true
	})
	return uid, got
}
