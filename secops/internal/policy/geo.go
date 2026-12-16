package policy

// 条目级来源条件与 GeoIP 索引。
//
// 旧字段 allow / manual_deny / geo 仍然只接受 CIDR，语义不变；
// 新增的 allow_entries / deny_entries 允许一条规则同时写 CIDR、国家与 ASN，
// 编译时从 state.Geo 里把国家/ASN 展开成前缀，缺库就明确报错，绝不产出空集合。

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"secops/internal/geo"
	"secops/internal/netutil"
	"secops/internal/store"
)

// SourceEntry 是一条"来源条件"：CIDR、国家、ASN 之间是 OR。
// 三类都为空视为非法条目（否则它会静默地什么都不封）。
type SourceEntry struct {
	CIDRs     []string `json:"cidrs,omitempty"`
	Countries []string `json:"countries,omitempty"`
	ASNs      []int    `json:"asns,omitempty"`
	Note      string   `json:"note,omitempty"`
}

// GeoIndex 是 state.Geo 的只读索引：
// 国家/省/市集合按规范化键（"cn" / "cn-jiangsu" / "cn-jiangsu-nanjing"）精确索引，
// ASN 键为 "asn:<号>"。层级之间不互相合并：引用 CN 只会用 `cn`，不会把省/市集合算进去。
// 旧版 "city:<国家码>" 键仍按国家解析，保持历史行为。
type GeoIndex struct {
	Countries map[string][]netip.Prefix
	ASNs      map[int][]netip.Prefix
}

// NewGeoIndex 返回可直接使用（resolver 不会 nil panic）的空索引。
func NewGeoIndex() GeoIndex {
	return GeoIndex{Countries: map[string][]netip.Prefix{}, ASNs: map[int][]netip.Prefix{}}
}

// LoadGeoIndex 读取状态库里的地理集合。集合内容损坏时返回错误而不是忽略。
func LoadGeoIndex(statePath string) (GeoIndex, error) {
	idx := NewGeoIndex()
	st, err := store.Load(statePath)
	if err != nil {
		return idx, err
	}
	for key, g := range st.Geo {
		ps, err := netutil.ParseList(g.Entries)
		if err != nil {
			return idx, fmt.Errorf("地理集合 %s 里有非法前缀: %w", key, err)
		}
		k := strings.ToLower(strings.TrimSpace(key))
		switch {
		case strings.HasPrefix(k, "asn:"):
			n, err := strconv.Atoi(strings.TrimPrefix(k, "asn:"))
			if err != nil || n <= 0 {
				continue
			}
			idx.ASNs[n] = append(idx.ASNs[n], ps...)
		case strings.HasPrefix(k, "city:"):
			// 兼容按城市构建时可能带上的前缀键：国家部分仍按国家解析
			idx.Countries[strings.TrimPrefix(k, "city:")] = append(idx.Countries[strings.TrimPrefix(k, "city:")], ps...)
		default:
			idx.Countries[k] = append(idx.Countries[k], ps...)
		}
	}
	return idx, nil
}

// entrySources 是一条条目展开后的前缀：plain 进国家/手工集合，asn 进 ASN 集合。
type entrySources struct {
	plain []netip.Prefix
	asn   []netip.Prefix
}

// resolveEntry 展开条目并返回由此产生的告警（白名单冲突等由调用方判断）。
func (idx GeoIndex) resolveEntry(e SourceEntry, field string, i int) (entrySources, error) {
	var out entrySources
	if len(e.CIDRs) == 0 && len(e.Countries) == 0 && len(e.ASNs) == 0 {
		return out, fmt.Errorf("%s[%d] 没有任何来源条件（cidrs/countries/asns 全空）", field, i)
	}
	if len(e.CIDRs) > 0 {
		ps, err := netutil.ParseList(e.CIDRs)
		if err != nil {
			return out, fmt.Errorf("%s[%d] cidrs 解析失败: %w", field, i, err)
		}
		out.plain = append(out.plain, ps...)
	}
	for _, raw := range e.Countries {
		ref := strings.ToLower(strings.TrimSpace(raw))
		if ref == "" {
			continue
		}
		if !geo.ValidCollectionRef(ref) {
			return out, fmt.Errorf("%s[%d] 地理集合引用格式不对：%q（应为 CN / CN-jiangsu / CN-jiangsu-nanjing 这种层级键）", field, i, raw)
		}
		ps, ok := idx.Countries[ref]
		if !ok || len(ps) == 0 {
			if len(ref) == 2 {
				return out, fmt.Errorf("%s[%d] 引用国家 %s，但状态库里没有该国家的集合：先装 GeoLite2 Country 或 City 库并生成该国家（缺库不允许静默变成空集合）", field, i, strings.ToUpper(raw))
			}
			return out, fmt.Errorf("%s[%d] 引用 %s，但状态库里没有这一层级的集合：先在『地理与集合』里按该层级生成（缺集合不允许静默变成空集合）", field, i, strings.ToUpper(raw))
		}
		out.plain = append(out.plain, ps...)
	}
	for _, n := range e.ASNs {
		if n <= 0 || n > 4294967295 {
			return out, fmt.Errorf("%s[%d] ASN 必须是 1..4294967295 的整数：%d", field, i, n)
		}
		ps, ok := idx.ASNs[n]
		if !ok || len(ps) == 0 {
			return out, fmt.Errorf("%s[%d] 引用 ASN %d，但状态库里没有该 ASN 的集合：先装 GeoLite2-ASN-CSV 并生成 ASN %d（缺库不允许静默变成空集合）", field, i, n, n)
		}
		out.asn = append(out.asn, ps...)
	}
	return out, nil
}
