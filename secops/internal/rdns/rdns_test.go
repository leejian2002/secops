package rdns

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeResolver struct {
	addr  map[string][]string
	host  map[string][]string
	err   error
	delay time.Duration
}

func (f fakeResolver) LookupAddr(ctx context.Context, ip string) ([]string, error) {
	if f.delay > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(f.delay):
		}
	}
	if f.err != nil {
		return nil, f.err
	}
	return f.addr[ip], nil
}

func (f fakeResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.host[host], nil
}

func TestVerifyGooglebot(t *testing.T) {
	r := fakeResolver{
		addr: map[string][]string{"66.249.66.1": {"crawl-66-249-66-1.googlebot.com."}},
		host: map[string][]string{"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"}},
	}
	v := New(r, time.Second)
	got := v.Verify(context.Background(), "66.249.66.1")
	if !got.Verified || got.Crawler != "Googlebot" {
		t.Fatalf("应验证为 Googlebot: %+v", got)
	}
	if got.Trust("Mozilla/5.0 (compatible; Googlebot/2.1)") != "verified" {
		t.Errorf("验证通过应为 verified")
	}

	// 第二次走缓存
	again := v.Verify(context.Background(), "66.249.66.1")
	if !again.Cached {
		t.Errorf("第二次应命中缓存: %+v", again)
	}
}

func TestVerifySpoofedPTR(t *testing.T) {
	r := fakeResolver{
		addr: map[string][]string{"203.0.113.9": {"crawl.googlebot.com."}},
		host: map[string][]string{"crawl.googlebot.com": {"198.51.100.1"}},
	}
	got := New(r, time.Second).Verify(context.Background(), "203.0.113.9")
	if got.Verified {
		t.Fatalf("正查不含原 IP 不能算验证通过: %+v", got)
	}
	if !strings.Contains(got.Reason, "伪造") {
		t.Errorf("原因应点明伪造 PTR: %s", got.Reason)
	}
	if got.Trust("Googlebot/2.1") != "mismatch" {
		t.Errorf("UA 声称爬虫但验证失败应为 mismatch")
	}
}

func TestVerifySuffixNotFooled(t *testing.T) {
	// evilgooglebot.com 不应被 .googlebot.com. 后缀匹配
	r := fakeResolver{addr: map[string][]string{"203.0.113.10": {"crawl.evilgooglebot.com."}}}
	got := New(r, time.Second).Verify(context.Background(), "203.0.113.10")
	if got.Verified || got.Crawler != "" {
		t.Fatalf("近似域名不应通过: %+v", got)
	}
}

func TestVerifyUnknownAndFailure(t *testing.T) {
	r := fakeResolver{addr: map[string][]string{"203.0.113.11": {"host.example.com."}}}
	got := New(r, time.Second).Verify(context.Background(), "203.0.113.11")
	if got.Verified || got.Trust("Mozilla/5.0") != "unknown" {
		t.Errorf("普通主机应为 unknown: %+v", got)
	}

	// 解析失败：不返回 error，原因写清楚，并按负缓存记住
	bad := New(fakeResolver{err: errors.New("dns down")}, time.Second)
	got = bad.Verify(context.Background(), "203.0.113.12")
	if got.Verified || !strings.Contains(got.Reason, "反查失败") {
		t.Errorf("解析失败应降级为无法确认: %+v", got)
	}
	if !bad.Verify(context.Background(), "203.0.113.12").Cached {
		t.Errorf("失败结果应负缓存，避免反复打 DNS")
	}

	// 超时：阻塞的解析器必须在 timeout 内返回
	slow := New(fakeResolver{delay: time.Second}, 50*time.Millisecond)
	start := time.Now()
	got = slow.Verify(context.Background(), "203.0.113.13")
	if time.Since(start) > 500*time.Millisecond {
		t.Errorf("超时控制失效，耗时 %v", time.Since(start))
	}
	if got.Verified {
		t.Errorf("超时不能算验证通过: %+v", got)
	}
}

func TestClaimedBot(t *testing.T) {
	cases := map[string]string{
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)": "Googlebot",
		"Mozilla/5.0 (compatible; bingbot/2.0)":                                    "Bingbot",
		"Baiduspider/2.0":                                                          "Baiduspider",
		"Mozilla/5.0 (X11; Linux x86_64)":                                          "",
		"sqlmap/1.8":                                                               "",
	}
	for ua, want := range cases {
		if got := ClaimedBot(ua); got != want {
			t.Errorf("ClaimedBot(%q)=%q，期望 %q", ua, got, want)
		}
	}
}
