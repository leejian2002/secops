// Package netutil 提供 CIDR 解析、聚合、包含判断、区间转前缀与黑白名单冲突检测。
//
// 设计约束：仅使用标准库（零第三方依赖），保证离线可编译、可交叉编译、可审计。
package netutil

import (
	"bufio"
	"fmt"

	"math/big"
	"net/netip"
	"os"
	"sort"
	"strings"
)

// Parse 接受单 IP 或 CIDR。单 IP 补成 /32 或 /128；"IP:port" / "[IPv6]:port" 会先剥掉端口。
func Parse(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("空地址")
	}
	if strings.HasPrefix(s, "[") {
		if h, _, ok := strings.Cut(s, "]"); ok {
			s = strings.TrimPrefix(h, "[")
		}
	} else if !strings.ContainsRune(s, '/') && strings.Count(s, ":") == 1 {
		if h, _, ok := strings.Cut(s, ":"); ok && h != "" {
			s = h
		}
	}
	if strings.ContainsRune(s, '/') {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("解析 %q 失败: %w", s, err)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("解析 %q 失败: %w", s, err)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// ParseList 解析一组条目，任一条失败即返回错误（策略文件必须要么全对要么全拒）。
func ParseList(items []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(items))
	for i, it := range items {
		p, err := Parse(it)
		if err != nil {
			return nil, fmt.Errorf("第 %d 项: %w", i+1, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// ParseFile 读取文件，每行一个 IP/CIDR，忽略空行与 # // ; 注释，允许行尾注释。
func ParseFile(path string) ([]netip.Prefix, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []netip.Prefix
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		s := sc.Text()
		if i := strings.IndexAny(s, "#;"); i >= 0 {
			s = s[:i]
		}
		if i := strings.Index(s, "//"); i >= 0 {
			s = s[:i]
		}
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := Parse(s)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, line, err)
		}
		out = append(out, p)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Contains 判断父前缀是否覆盖子前缀（含相等）。
func Contains(parent, child netip.Prefix) bool {
	if parent.Addr().BitLen() != child.Addr().BitLen() {
		return false
	}
	if parent.Bits() > child.Bits() {
		return false
	}
	return parent.Contains(child.Addr())
}

// SplitFamilies 拆成 v4 / v6 两组。
func SplitFamilies(ps []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range ps {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return
}

// trie 是按位的前缀树，用于 O(bits) 的"是否有前缀覆盖我"查询。
type trieNode struct {
	c    [2]*trieNode
	term bool
}

type trie struct {
	root *trieNode
	bits int
}

func newTrie(bits int) *trie { return &trie{root: &trieNode{}, bits: bits} }

func bitAt(a netip.Addr, i int) uint8 {
	if a.Is4() {
		b := a.As4()
		return (b[i/8] >> uint(7-i%8)) & 1
	}
	b := a.As16()
	return (b[i/8] >> uint(7-i%8)) & 1
}

func (t *trie) insert(p netip.Prefix) {
	p = p.Masked()
	n := t.root
	a := p.Addr()
	for i := 0; i < p.Bits(); i++ {
		k := bitAt(a, i)
		if n.c[k] == nil {
			n.c[k] = &trieNode{}
		}
		n = n.c[k]
	}
	n.term = true
}

// findCovering 返回覆盖 p 的最长已存前缀（可能是 p 本身或它的祖先）。
func (t *trie) findCovering(p netip.Prefix) (netip.Prefix, bool) {
	p = p.Masked()
	n := t.root
	a := p.Addr()
	best := -1
	if n.term {
		best = 0
	}
	for i := 0; i < p.Bits(); i++ {
		k := bitAt(a, i)
		if n.c[k] == nil {
			break
		}
		n = n.c[k]
		if n.term {
			best = i + 1
		}
	}
	if best < 0 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, best).Masked(), true
}

func (t *trie) prune(n *trieNode) {
	for k := 0; k < 2; k++ {
		if n.c[k] != nil {
			t.prune(n.c[k])
		}
	}
	if n.c[0] != nil && n.c[1] != nil &&
		leafTerm(n.c[0]) && leafTerm(n.c[1]) {
		n.term = true
		n.c[0], n.c[1] = nil, nil
	}
}

func leafTerm(n *trieNode) bool {
	return n.term && n.c[0] == nil && n.c[1] == nil
}

// collect 收集所有"终止"前缀；遇到 term 即停止下探（因为已被父覆盖）。
func (t *trie) collect(n *trieNode, depth int, addr []byte, out *[]netip.Prefix) {
	if n == nil {
		return
	}
	if n.term {
		poutAddr(addr, depth, t.bits, out)
		return
	}
	for k := 0; k < 2; k++ {
		if n.c[k] == nil {
			continue
		}
		if k == 1 {
			addr[depth/8] |= 1 << uint(7-depth%8)
		} else {
			addr[depth/8] &^= 1 << uint(7-depth%8)
		}
		t.collect(n.c[k], depth+1, addr, out)
	}
	if depth/8 < len(addr) {
		addr[depth/8] &^= 1 << uint(7-depth%8)
	}
}

func poutAddr(addr []byte, depth, bits int, out *[]netip.Prefix) {
	if bits == 32 {
		var b [4]byte
		copy(b[:], addr[:4])
		a := netip.AddrFrom4(b)
		*out = append(*out, netip.PrefixFrom(a, depth).Masked())
		return
	}
	var b [16]byte
	copy(b[:], addr[:16])
	a := netip.AddrFrom16(b)
	*out = append(*out, netip.PrefixFrom(a, depth).Masked())
}

func (t *trie) all() []netip.Prefix {
	var addr []byte
	if t.bits == 32 {
		addr = make([]byte, 4)
	} else {
		addr = make([]byte, 16)
	}
	var out []netip.Prefix
	t.collect(t.root, 0, addr, &out)
	return out
}

// Aggregate 合并同族前缀：去重、去子集、合并相邻兄弟块。
// 输入可混合 v4/v6，输出按地址排序（v4 在前）。
func Aggregate(ps []netip.Prefix) []netip.Prefix {
	var v4Set, v6Set []netip.Prefix
	for _, p := range ps {
		if p.Addr().Is4() {
			v4Set = append(v4Set, p.Masked())
		} else {
			v6Set = append(v6Set, p.Masked())
		}
	}
	aggr := func(items []netip.Prefix, bits int) []netip.Prefix {
		if len(items) == 0 {
			return nil
		}
		tr := newTrie(bits)
		for _, p := range items {
			tr.insert(p)
		}
		tr.prune(tr.root)
		res := tr.all()
		sortPrefixes(res)
		return res
	}
	res := append(aggr(v4Set, 32), aggr(v6Set, 128)...)
	return res
}

func sortPrefixes(ps []netip.Prefix) {
	// 先按地址，再按前缀长度（短前缀在前，便于人读与 diff）
	sort.Slice(ps, func(i, j int) bool {
		if c := ps[i].Addr().Compare(ps[j].Addr()); c != 0 {
			return c < 0
		}
		return ps[i].Bits() < ps[j].Bits()
	})
}

// RangeToPrefixes 把 [first,last] 闭区间切成最少的 CIDR 块。
// 这是 GeoIP CSV（首地址,末地址）转 nft 集合的核心算法。
func RangeToPrefixes(first, last netip.Addr) ([]netip.Prefix, error) {
	if first.BitLen() != last.BitLen() {
		return nil, fmt.Errorf("区间首尾地址族不一致")
	}
	if first.Is4() {
		a, b := uint64(addrToU32(first)), uint64(addrToU32(last))
		if a > b {
			return nil, fmt.Errorf("区间首地址大于末地址")
		}
		var out []netip.Prefix
		for a <= b {
			// blockBits = 可对齐的块大小（2 的幂），受"2^blockBits 不能越过区间尾部"约束
			blockBits := uint(32)
			if a != 0 {
				blockBits = trailingZeros64(a)
			}
			rem := b - a + 1
			for blockBits > 0 && (uint64(1)<<blockBits) > rem {
				blockBits--
			}
			if blockBits == 32 {
				// 整个 0.0.0.0/0
				out = append(out, netip.PrefixFrom(u32ToAddr(uint32(a)), 0))
				break
			}
			out = append(out, netip.PrefixFrom(u32ToAddr(uint32(a)), int(32-blockBits)))
			a += uint64(1) << blockBits
		}
		return out, nil
	}
	return rangeToPrefixesV6(first, last)
}

func addrToU32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func u32ToAddr(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// trailingZeros64 返回末尾 0 的个数（即该地址对 2^k 的天然对齐度）。
func trailingZeros64(v uint64) uint {
	if v == 0 {
		return 64
	}
	n := uint(0)
	for v&1 == 0 {
		v >>= 1
		n++
	}
	return n
}

func addrToBig(a netip.Addr) *big.Int {
	b := a.As16()
	return new(big.Int).SetBytes(b[:])
}

func bigToAddr(v *big.Int) netip.Addr {
	var b [16]byte
	bytes := v.Bytes()
	copy(b[16-len(bytes):], bytes)
	return netip.AddrFrom16(b)
}

func rangeToPrefixesV6(first, last netip.Addr) ([]netip.Prefix, error) {
	a, b := addrToBig(first), addrToBig(last)
	if a.Cmp(b) > 0 {
		return nil, fmt.Errorf("区间首地址大于末地址")
	}
	one := big.NewInt(1)
	var out []netip.Prefix
	iter := 0
	for a.Cmp(b) <= 0 {
		if iter++; iter > 4_000_000 {
			return nil, fmt.Errorf("区间过大或计算异常，已中止")
		}
		// 与 IPv4 同一算法：blockBits 取"地址对齐度"与"剩余跨度"的较小者
		blockBits := uint(128)
		if a.Sign() != 0 {
			blockBits = a.TrailingZeroBits()
		}
		rem := new(big.Int).Sub(b, a)
		rem.Add(rem, one)
		for blockBits > 0 && new(big.Int).Lsh(one, blockBits).Cmp(rem) > 0 {
			blockBits--
		}
		if blockBits == 0 {
			out = append(out, netip.PrefixFrom(bigToAddr(a), 128))
		} else if blockBits >= 128 {
			// 整个 ::/0
			out = append(out, netip.PrefixFrom(netip.IPv6Unspecified(), 0))
			break
		} else {
			out = append(out, netip.PrefixFrom(bigToAddr(a), 128-int(blockBits)).Masked())
		}
		a = new(big.Int).Add(a, new(big.Int).Lsh(one, blockBits))
	}
	return out, nil
}

// Elements 渲染成 nft 集合的 elements 列表。
func Elements(ps []netip.Prefix) string {
	if len(ps) == 0 {
		return ""
	}
	ss := make([]string, 0, len(ps))
	for _, p := range ps {
		ss = append(ss, p.String())
	}
	return strings.Join(ss, ",\n    ")
}

// Conflict 描述一条黑白名单冲突。
type Conflict struct {
	Kind  string // allow_covers_deny | deny_covers_allow
	Deny  netip.Prefix
	Allow netip.Prefix
	Note  string
}

func (c Conflict) String() string {
	return fmt.Sprintf("%s: allow=%s deny=%s (%s)", c.Kind, c.Allow, c.Deny, c.Note)
}

// CheckConflicts 双向检查白名单与黑名单的包含/交集关系。
//
// 两个方向都要查：
//   - allow_covers_deny：白名单盖住黑名单条目 → 该条黑名单实际不生效（需要抑制并记账）
//   - deny_covers_allow：黑名单盖住白名单条目 → 白名单实际不生效（更严重，默认阻断应用）
func CheckConflicts(allow, deny []netip.Prefix) ([]Conflict, []Conflict) {
	var v4a, v6a = SplitFamilies(allow)
	var v4d, v6d = SplitFamilies(deny)

	var allowCoversDeny, denyCoversAllow []Conflict

	pair := func(as, ds []netip.Prefix, bits int) {
		if len(as) == 0 || len(ds) == 0 {
			return
		}
		at := newTrie(bits)
		for _, p := range as {
			at.insert(p)
		}
		dt := newTrie(bits)
		for _, p := range ds {
			dt.insert(p)
		}
		for _, d := range ds {
			// allow 侧是否有祖先覆盖 d（且不是 d 自己，避免同一条目误报）
			if cov, ok := at.findCovering(d); ok {
				allowCoversDeny = append(allowCoversDeny, Conflict{
					Kind: "allow_covers_deny", Deny: d, Allow: cov,
					Note: "白名单覆盖该黑名单条目，黑名单不会生效",
				})
			}
		}
		for _, a := range as {
			if cov, ok := dt.findCovering(a); ok {
				denyCoversAllow = append(denyCoversAllow, Conflict{
					Kind: "deny_covers_allow", Deny: cov, Allow: a,
					Note: "黑名单覆盖该白名单条目，白名单不会生效（可能造成失联）",
				})
			}
		}
	}
	pair(v4a, v4d, 32)
	pair(v6a, v6d, 128)
	return allowCoversDeny, denyCoversAllow
}
