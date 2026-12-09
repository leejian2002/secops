package auth

import (
	"sync"
	"time"
)

// Limiter 是登录失败的滑动窗口限流器，按用户名和来源 IP 各记一份。
//
// 设计取舍：只保存在内存、固定窗口（默认 15 分钟 5 次）。进程重启后计数清零，
// 对单机回环管理面足够；不引入额外存储，也不误伤正常登录。
type Limiter struct {
	max    int
	window time.Duration

	mu    sync.Mutex
	users map[string]*attempt
	ips   map[string]*attempt
	calls int
}

type attempt struct {
	failures     int
	windowStart  time.Time
	blockedUntil time.Time
}

// NewLimiter 创建限流器；max <= 0 时用 5，window <= 0 时用 15 分钟。
func NewLimiter(max int, window time.Duration) *Limiter {
	if max <= 0 {
		max = 5
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	return &Limiter{max: max, window: window, users: map[string]*attempt{}, ips: map[string]*attempt{}}
}

// Blocked 判断当前是否因失败过多被暂时拒绝，并返回剩余等待时间。
func (l *Limiter) Blocked(user, ip string) (bool, time.Duration) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now)
	var wait time.Duration
	for _, a := range []*attempt{l.users[user], l.ips[ip]} {
		if a == nil {
			continue
		}
		if now.Before(a.blockedUntil) {
			if d := a.blockedUntil.Sub(now); d > wait {
				wait = d
			}
		}
	}
	return wait > 0, wait
}

// Fail 记录一次失败。达到阈值后，用户名与 IP 同时进入锁定期。
func (l *Limiter) Fail(user, ip string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.bumpLocked(l.users, user, now)
	l.bumpLocked(l.ips, ip, now)
}

func (l *Limiter) bumpLocked(m map[string]*attempt, key string, now time.Time) {
	if key == "" {
		return
	}
	a := m[key]
	if a == nil || now.After(a.windowStart.Add(l.window)) {
		a = &attempt{windowStart: now}
		m[key] = a
	}
	a.failures++
	if a.failures >= l.max {
		a.blockedUntil = now.Add(l.window)
	}
}

// Reset 在登录成功后清掉该用户名的失败计数（IP 计数保留，防止换账号撞库）。
func (l *Limiter) Reset(user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.users, user)
}

func (l *Limiter) pruneLocked(now time.Time) {
	l.calls++
	if l.calls%128 != 0 {
		return
	}
	cutoff := now.Add(-2 * l.window)
	for k, a := range l.users {
		if a.windowStart.Before(cutoff) && a.blockedUntil.Before(now) {
			delete(l.users, k)
		}
	}
	for k, a := range l.ips {
		if a.windowStart.Before(cutoff) && a.blockedUntil.Before(now) {
			delete(l.ips, k)
		}
	}
}
