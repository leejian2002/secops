// Package intel 实现恶意 IP 情报的拉取、解析、清洗与入库。
//
// 许可约束（务必遵守，见方案文档 §2.2）：
//   - 第三方源（abuse.ch / Spamhaus 等）只在**本机运行时自用**，不随本产品再分发；
//     若源要求 Auth-Key，由最终用户自己填，产品不内置任何共享 key。
//   - 本包只负责"拉到内存/本地快照"，不提供对外发布接口。
package intel

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"secops/internal/config"
	"secops/internal/netutil"
	"secops/internal/store"
)

// Drop 记录一条被丢弃的候选及其原因（用于 UI 展示"为什么这个源只生效了 3 万条"）。
type Drop struct {
	Entry  string `json:"entry"`
	Reason string `json:"reason"`
}

// Options 控制清洗策略。
type Options struct {
	MinPrefixBits int
	// ExcludeAddrs 本机自身 IP（绝不把自己的地址封了）
	ExcludeAddrs []netip.Addr
	// ExcludePrefixes 本机管理网段、内网段等硬白名单
	ExcludePrefixes []netip.Prefix
}

func osReadFile(p string) ([]byte, error) { return os.ReadFile(p) }

// 保留/特殊用途网段：情报源里混进这些通常是源侧错误，直接丢弃。
var reservedPrefixes = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32",
}

var reserved []netip.Prefix

func init() {
	for _, s := range reservedPrefixes {
		p, err := netip.ParsePrefix(s)
		if err == nil {
			reserved = append(reserved, p)
		}
	}
}

// Parse 从纯文本中提取 IP/CIDR 候选（只取每行第一个字段，兼容 abuse.ch 的头部注释）。
func Parse(b []byte) []string {
	var out []string
	for _, line := range bytes.Split(b, []byte("\n")) {
		s := string(line)
		if i := strings.IndexAny(s, "#;"); i >= 0 {
			s = s[:i]
		}
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		// abuse.ch 的 ipblocklist 是 "- 1.2.3.4" 形式；也有 csv 形式，取第一个看起来像地址的字段
		for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\t' || r == ' ' || r == '-' }) {
			f = strings.TrimSpace(f)
			if f == "" {
				continue
			}
			if _, err := netutil.Parse(f); err == nil {
				out = append(out, f)
				break
			}
			// SSLBL 的 sslipblacklist.txt 是 "1.2.3.4:443" 形式：端口不是情报，剥掉再试
			if ap, err := netip.ParseAddrPort(f); err == nil {
				out = append(out, ap.Addr().String())
				break
			}
		}
	}
	return out
}

func shorter(p netip.Prefix, minBits int) bool {
	if p.Addr().Is4() {
		return p.Bits() < minBits
	}
	return p.Bits() < minBits+96 // v6 的"最短"另算：v6 少于 96 位即相当于比 /8 更宽
}

// Sanitize 清洗候选：语法、保留网段、本机地址、过宽前缀。
func Sanitize(cands []string, o Options) ([]netip.Prefix, []Drop) {
	var kept []netip.Prefix
	var dropped []Drop
	seen := map[netip.Prefix]bool{}

	for _, c := range cands {
		p, err := netutil.Parse(c)
		if err != nil {
			dropped = append(dropped, Drop{c, "语法非法"})
			continue
		}
		if shorter(p, o.MinPrefixBits) {
			dropped = append(dropped, Drop{c, fmt.Sprintf("前缀过宽（/%d，下限 /%d）", p.Bits(), o.MinPrefixBits)})
			continue
		}
		for _, r := range reserved {
			if netutil.Contains(r, p) {
				dropped = append(dropped, Drop{c, "保留/私有网段"})
				p = netip.Prefix{}
				break
			}
		}
		if !p.IsValid() {
			continue
		}
		for _, a := range o.ExcludeAddrs {
			if p.Contains(a) {
				dropped = append(dropped, Drop{c, "包含本机地址"})
				p = netip.Prefix{}
				break
			}
		}
		if !p.IsValid() {
			continue
		}
		for _, ep := range o.ExcludePrefixes {
			if netutil.Contains(ep, p) {
				dropped = append(dropped, Drop{c, "命中本机白名单"})
				p = netip.Prefix{}
				break
			}
		}
		if !p.IsValid() {
			continue
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		kept = append(kept, p)
	}
	return netutil.Aggregate(kept), dropped
}

// Fetch 拉取一个源。鉴权头与 Accept 由 feed 自己声明：
//   - auth_header 留空：同时带 Auth-Key 与 Authorization（abuse.ch 的写法）；
//   - auth_header=Key：只带 Key（AbuseIPDB 的写法）；
//   - accept=text/plain：要纯文本（一行一个 IP），否则很多 API 默认回 JSON。
func Fetch(ctx context.Context, feed config.Feed, etag string) (body []byte, newETag string, notModified bool, err error) {
	if strings.HasPrefix(feed.URL, "file://") {
		b, e := osReadFile(strings.TrimPrefix(feed.URL, "file://"))
		return b, "", false, e
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feed.URL, nil)
	if err != nil {
		return nil, "", false, err
	}
	req.Header.Set("User-Agent", "secops/0.1 (+https://example.invalid/secops)")
	if feed.Accept != "" {
		req.Header.Set("Accept", feed.Accept)
	}
	if feed.AuthKey != "" {
		if feed.AuthHeader != "" {
			req.Header.Set(feed.AuthHeader, feed.AuthKey)
		} else {
			req.Header.Set("Auth-Key", feed.AuthKey)
			req.Header.Set("Authorization", "Bearer "+feed.AuthKey)
		}
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ResponseHeaderTimeout: 15 * time.Second,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil, etag, true, nil
	case http.StatusOK:
	case http.StatusTooManyRequests:
		return nil, "", false, fmt.Errorf("源返回 429（配额或 fair use 限流），请调大 min_interval_minutes，或检查账户当日额度")
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, "", false, fmt.Errorf("源返回 HTTP %d：auth_key 缺失或无效（%s）", resp.StatusCode, feed.Name)
	default:
		return nil, "", false, fmt.Errorf("源返回 HTTP %d", resp.StatusCode)
	}
	// 上限 64 MiB：防止恶意/异常大文件把内存吃干
	body, err = io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, "", false, err
	}
	return body, resp.Header.Get("ETag"), false, nil
}

// SyncResult 是一次同步的摘要。
type SyncResult struct {
	Feed          string `json:"feed"`
	NotModified   bool   `json:"not_modified"`
	Raw           int    `json:"raw_candidates"`
	Kept          int    `json:"kept"`
	Added         int    `json:"added"`
	Removed       int    `json:"removed"`
	Anomalous     bool   `json:"anomalous"`
	DroppedSample []Drop `json:"dropped_sample,omitempty"`
}

// Sync 执行一个源的完整流水线：拉取 → 解析 → 清洗 → 聚合 → 异常检测 → 返回新状态。
//
// prev 为 nil 表示首次同步。文件路径通过 override 传入（供离线导入与单测）。
func Sync(ctx context.Context, feed config.Feed, prev *store.FeedState, o Options, override string) (store.FeedState, SyncResult, error) {
	res := SyncResult{Feed: feed.Name}
	st := store.FeedState{URL: feed.URL, License: feed.License}
	if prev != nil {
		st = *prev
	}

	var body []byte
	var err error
	var etag string
	if override != "" {
		body, err = osReadFile(override)
	} else {
		var notModified bool
		body, etag, notModified, err = Fetch(ctx, feed, st.ETag)
		if err != nil {
			st.LastError = err.Error()
			return st, res, err
		}
		if notModified {
			res.NotModified = true
			st.LastError = ""
			return st, res, nil
		}
	}

	cands := Parse(body)
	res.Raw = len(cands)
	kept, dropped := Sanitize(cands, o)
	res.Kept = len(kept)
	if len(dropped) > 5 {
		res.DroppedSample = dropped[:5]
	} else {
		res.DroppedSample = dropped
	}

	// 异常检测：条数骤降说明源可能残缺/被截断，宁可不更新也不能把防护缩水
	newEntries := prefixStrings(kept)
	if prev != nil && prev.Count >= 100 && len(newEntries)*2 < prev.Count {
		res.Anomalous = true
		st.LastError = fmt.Sprintf("条数异常：由 %d 降到 %d，已拒绝更新", prev.Count, len(newEntries))
		return st, res, fmt.Errorf("%s", st.LastError)
	}

	oldSet := toSet(prev)
	newSet := toSet(&store.FeedState{Entries: newEntries})
	for k := range newSet {
		if !oldSet[k] {
			res.Added++
		}
	}
	for k := range oldSet {
		if !newSet[k] {
			res.Removed++
		}
	}

	st.Entries = newEntries
	st.Count = len(newEntries)
	st.UpdatedAt = time.Now().UTC()
	st.ETag = etag
	st.LastError = ""
	return st, res, nil
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

func toSet(st *store.FeedState) map[string]bool {
	m := map[string]bool{}
	if st == nil {
		return m
	}
	for _, e := range st.Entries {
		m[e] = true
	}
	return m
}
