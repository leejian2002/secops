// Package rdns 做爬虫的 rDNS 正反查：先反查 PTR，命中官方后缀后再正查，必须含原 IP。
//
// 定位（C 批 MVP）：只回答"这个 IP 是不是它声称的爬虫"，不直接封禁。
// 结论用于降权：UA 声称 Googlebot 但正反查对不上，只标注 mismatch，
// 交给上层决定（本包不写防火墙、不发告警）。
package rdns

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

// Resolver 是可替换的解析器（测试注入假实现，避免依赖外网）。
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// Verdict 是一次正反查的结论。
type Verdict struct {
	IP       string   `json:"ip"`
	PTR      []string `json:"ptr,omitempty"`
	Crawler  string   `json:"crawler,omitempty"`
	Verified bool     `json:"verified"`
	Reason   string   `json:"reason"`
	Cached   bool     `json:"cached,omitempty"`
}

// crawlerSuffixes 是各搜索引擎官方公布的 PTR 后缀（保留结尾点，避免被 evilgooglebot.com 骗过）。
var crawlerSuffixes = []struct{ suffix, name string }{
	{".googlebot.com.", "Googlebot"},
	{".google.com.", "Google"},
	{"search.msn.com.", "Bingbot"},
	{".baidu.com.", "Baiduspider"},
}

type cacheEntry struct {
	v   Verdict
	exp time.Time
}

const maxCache = 4096

// Verifier 带缓存与超时的正反查器，并发安全。
type Verifier struct {
	r       Resolver
	timeout time.Duration
	ttl     time.Duration
	now     func() time.Time

	mu    sync.Mutex
	cache map[string]cacheEntry
}

// New 创建 Verifier；resolver 为 nil 时用系统解析器，timeout<=0 时用 2s。
func New(r Resolver, timeout time.Duration) *Verifier {
	if r == nil {
		r = net.DefaultResolver
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &Verifier{r: r, timeout: timeout, ttl: time.Hour, now: time.Now, cache: map[string]cacheEntry{}}
}

// Verify 对 IP 做反查 + 正查；任何失败都返回 Verified=false 与原因，不返回 error。
//
// 失败策略：解析超时/失败按"无法确认"处理（负缓存 5 分钟），
// 这样 CDN/DNS 抖动不会让调用方卡住，也不会把未知当成已验证。
func (v *Verifier) Verify(ctx context.Context, ip string) Verdict {
	ip = strings.TrimSpace(ip)
	out := Verdict{IP: ip}
	if net.ParseIP(ip) == nil {
		out.Reason = "不是合法 IP"
		return out
	}
	if c, ok := v.fromCache(ip); ok {
		c.Cached = true
		return c
	}

	cctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()

	names, err := v.r.LookupAddr(cctx, ip)
	if err != nil || len(names) == 0 {
		out.Reason = "PTR 反查失败或无记录"
		v.put(ip, out, 5*time.Minute)
		return out
	}
	out.PTR = names

	var matched *struct{ suffix, name string }
	var matchedHost string
	for i := range crawlerSuffixes {
		for _, n := range names {
			normalized := strings.ToLower(strings.TrimSuffix(n, ".")) + "."
			if strings.HasSuffix(normalized, crawlerSuffixes[i].suffix) {
				matched = &crawlerSuffixes[i]
				matchedHost = strings.TrimSuffix(n, ".")
				break
			}
		}
		if matched != nil {
			break
		}
	}
	if matched == nil {
		out.Reason = "PTR 不在爬虫白名单"
		v.put(ip, out, 5*time.Minute)
		return out
	}
	out.Crawler = matched.name

	fwd, err := v.r.LookupHost(cctx, matchedHost)
	if err != nil || len(fwd) == 0 {
		out.Reason = "白名单 PTR 正查失败"
		v.put(ip, out, 5*time.Minute)
		return out
	}
	want := net.ParseIP(ip)
	for _, h := range fwd {
		if got := net.ParseIP(h); got != nil && got.Equal(want) {
			out.Verified = true
			out.Reason = "PTR 命中 " + matched.suffix + "，正查包含原 IP"
			v.put(ip, out, v.ttl)
			return out
		}
	}
	out.Reason = "PTR 声称是 " + matched.name + "，但正查不含该 IP（伪造 PTR）"
	v.put(ip, out, 5*time.Minute)
	return out
}

// Trust 结合 UA 声称的身份给出信任等级：verified | mismatch | unknown。
//
// mismatch 只表示"UA 说是爬虫但正反查对不上"，用于降权，不用于直接封禁。
func (v Verdict) Trust(ua string) string {
	if v.Verified {
		return "verified"
	}
	if ClaimedBot(ua) != "" {
		return "mismatch"
	}
	return "unknown"
}

// ClaimedBot 返回 UA 里声称的爬虫名（只看声明，不验证）。
func ClaimedBot(ua string) string {
	l := strings.ToLower(ua)
	for _, b := range []struct{ key, name string }{
		{"googlebot", "Googlebot"},
		{"google-inspectiontool", "Google"},
		{"bingbot", "Bingbot"},
		{"baiduspider", "Baiduspider"},
		{"yandexbot", "YandexBot"},
		{"duckduckbot", "DuckDuckBot"},
		{"slurp", "Yahoo"},
	} {
		if strings.Contains(l, b.key) {
			return b.name
		}
	}
	return ""
}

func (v *Verifier) fromCache(ip string) (Verdict, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, ok := v.cache[ip]
	if !ok || v.now().After(c.exp) {
		return Verdict{}, false
	}
	return c.v, true
}

func (v *Verifier) put(ip string, ver Verdict, ttl time.Duration) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.cache) >= maxCache {
		now := v.now()
		for k, c := range v.cache {
			if now.After(c.exp) {
				delete(v.cache, k)
			}
		}
		if len(v.cache) >= maxCache {
			// 都是热点记录时直接清空：这是缓存，不是数据源
			v.cache = map[string]cacheEntry{}
		}
	}
	v.cache[ip] = cacheEntry{v: ver, exp: v.now().Add(ttl)}
}
