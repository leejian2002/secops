//go:build !linux

package api

import "net"

// 非 Linux 平台没有 SO_PEERCRED 语义；返回 false 表示"无法验证身份"，
// 调用方会拒绝请求（fail-closed）。
func peerUID(c net.Conn) (int, bool) { return 0, false }
