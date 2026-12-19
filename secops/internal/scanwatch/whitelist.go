package scanwatch

import (
	"net/netip"

	"secops/internal/policy"
)

// Whitelist 是防火墙允许名单的只读视图：从 fw 策略读取 allow / allow_entries
// 的 CIDR，供 scanwatch 抑制"已加白"IP 的事件。只读，不写防火墙。
//
// 与忽略名单的区别在于语义：忽略 = 不告警但 IP 仍被视为可疑；
// 加白名单 = 该 IP 已受信任，scanwatch 不应再把它当作可疑来源。
type Whitelist struct {
	cidrs []netip.Prefix
}

// LoadWhitelist 读取策略目录里的允许 CIDR。策略文件不存在或解析失败时返回
// 空白名单（即不抑制任何 IP）。
func LoadWhitelist(policyDir string) *Whitelist {
	return &Whitelist{cidrs: policy.LoadAllowCIDRs(policyDir)}
}

// Contains 判断 IP 是否落在允许名单的任一 CIDR 内。
func (w *Whitelist) Contains(ip string) bool {
	if w == nil || len(w.cidrs) == 0 {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, p := range w.cidrs {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
