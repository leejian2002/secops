package policy

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// IPMatchHit 表示某个 IP 命中了一条来源条目，并指明命中的具体前缀。
type IPMatchHit struct {
	Entry       SourceEntry `json:"entry"`
	MatchedCIDR string      `json:"matched_cidr"`
}

// IPMatchResult 是单个 IP 在策略白名单/禁止集合中的命中情况。
type IPMatchResult struct {
	IP      string       `json:"ip"`
	InAllow []IPMatchHit `json:"in_allow,omitempty"`
	InDeny  []IPMatchHit `json:"in_deny,omitempty"`
	Matched bool         `json:"matched"`
}

// MatchIP 判断 ip 是否落入 spec 的白名单/禁止集合条目，返回所有命中条目及命中的前缀。
//
// 覆盖两类来源：结构化条目（allow_entries/deny_entries，含 CIDR 与国家/ASN 展开）
// 与旧式扁平 CIDR（allow/manual_deny，迁移前存量）。条目引用缺失的地理集合时跳过该条，
// 不阻断整体查询——查询是只读的，不应因一个坏条目而全失败。
func MatchIP(spec Spec, idx GeoIndex, ip string) (IPMatchResult, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return IPMatchResult{}, fmt.Errorf("IP 不合法: %v", err)
	}
	res := IPMatchResult{IP: addr.String()}
	seen := map[string]bool{}
	add := func(list *[]IPMatchHit, e SourceEntry, p netip.Prefix) {
		k := entryKey(e)
		if seen[k] {
			return
		}
		seen[k] = true
		*list = append(*list, IPMatchHit{Entry: e, MatchedCIDR: p.String()})
	}

	scanEntries := func(entries []SourceEntry, field string, allow bool) {
		for i, e := range entries {
			src, err := idx.resolveEntry(e, field, i)
			if err != nil {
				continue // 引用缺失集合，跳过，不阻断其他条目
			}
			for _, p := range src.plain {
				if p.Contains(addr) {
					if allow {
						add(&res.InAllow, e, p)
					} else {
						add(&res.InDeny, e, p)
					}
				}
			}
			for _, p := range src.asn {
				if p.Contains(addr) {
					if allow {
						add(&res.InAllow, e, p)
					} else {
						add(&res.InDeny, e, p)
					}
				}
			}
		}
	}
	scanCIDRs := func(cidrs []string, allow bool) {
		for _, c := range cidrs {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				continue
			}
			if p.Contains(addr) {
				e := SourceEntry{CIDRs: []string{c}}
				if allow {
					add(&res.InAllow, e, p)
				} else {
					add(&res.InDeny, e, p)
				}
			}
		}
	}

	scanEntries(spec.AllowEntries, "allow_entries", true)
	scanEntries(spec.DenyEntries, "deny_entries", false)
	scanCIDRs(spec.Allow, true)
	scanCIDRs(spec.ManualDeny, false)

	res.Matched = len(res.InAllow) > 0 || len(res.InDeny) > 0
	return res, nil
}

// entryKey 用排序后的 CIDR/国家/ASN 组合作为条目唯一键，与编辑接口的去重口径一致。
func entryKey(e SourceEntry) string {
	cs := append([]string{}, e.CIDRs...)
	sort.Strings(cs)
	cc := append([]string{}, e.Countries...)
	sort.Strings(cc)
	as := append([]int{}, e.ASNs...)
	sort.Ints(as)
	parts := []string{strings.Join(cs, ","), strings.Join(cc, ",")}
	for _, n := range as {
		parts = append(parts, fmt.Sprintf("asn:%d", n))
	}
	return strings.Join(parts, "|")
}
