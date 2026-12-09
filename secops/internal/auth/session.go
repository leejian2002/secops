package auth

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"time"
)

// Session 是一次登录后的服务端会话。会话只保存在管理面进程内存中，
// 进程重启即失效（这是有意的：不把会话令牌落盘）。
type Session struct {
	ID        string
	User      string
	CSRF      string
	CreatedAt time.Time
	ExpiresAt time.Time
	Remote    string
	UserAgent string
}

// Expired 判断会话是否过期。
func (s *Session) Expired(now time.Time) bool { return !now.Before(s.ExpiresAt) }

// SessionManager 管理内存会话表。
type SessionManager struct {
	ttl  time.Duration
	mu   sync.Mutex
	m    map[string]*Session
	last int
}

// NewSessionManager 创建会话管理器；ttl <= 0 时使用 8 小时。
func NewSessionManager(ttl time.Duration) *SessionManager {
	if ttl <= 0 {
		ttl = 8 * time.Hour
	}
	return &SessionManager{ttl: ttl, m: make(map[string]*Session)}
}

// TTL 返回会话有效期。
func (m *SessionManager) TTL() time.Duration { return m.ttl }

// Create 新建会话（登录成功时调用，天然避免会话固定）。
func (m *SessionManager) Create(user, remote, userAgent string) (*Session, error) {
	id, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	s := &Session{
		ID: id, User: user, CSRF: csrf,
		CreatedAt: now, ExpiresAt: now.Add(m.ttl),
		Remote: remote, UserAgent: userAgent,
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maybePruneLocked(now)
	// 防止 token 碰撞（概率可忽略）或内存无限增长
	for {
		if _, exists := m.m[id]; !exists {
			break
		}
		if id, err = randomToken(32); err != nil {
			return nil, err
		}
		s.ID = id
	}
	m.m[id] = s
	return s, nil
}

// Get 取会话并检查过期；过期会话会被删除。
func (m *SessionManager) Get(id string) (*Session, bool) {
	if id == "" {
		return nil, false
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.m[id]
	if !ok {
		return nil, false
	}
	if s.Expired(now) {
		delete(m.m, id)
		return nil, false
	}
	return s, true
}

// Delete 删除会话（登出）。
func (m *SessionManager) Delete(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.m, id)
}

// DeleteUser 删除某个账号的会话（改密后踢掉其它登录），可保留当前会话。
func (m *SessionManager) DeleteUser(user, exceptID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, s := range m.m {
		if s.User == user && id != exceptID {
			delete(m.m, id)
			n++
		}
	}
	return n
}

// Len 返回当前会话数（测试/状态用）。
func (m *SessionManager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.m)
}

func (m *SessionManager) maybePruneLocked(now time.Time) {
	m.last++
	if m.last%128 != 0 && len(m.m) < 4096 {
		return
	}
	for id, s := range m.m {
		if s.Expired(now) {
			delete(m.m, id)
		}
	}
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成随机令牌失败: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
