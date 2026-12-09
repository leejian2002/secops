package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ErrAlreadyInitialized 表示已经存在账号，首次初始化只能做一次。
var ErrAlreadyInitialized = errors.New("管理台账号已初始化")

// ErrInvalidOldPassword 表示改密时当前密码不正确。
var ErrInvalidOldPassword = errors.New("当前密码不正确")

// Username 规则：3..32 位，首字符必须是字母或数字，避免空白/控制字符进入 URL 与日志。
var usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$`)

// User 是一个管理台账号。只存密码哈希，不存明文。
type User struct {
	Username     string    `json:"username"`
	PasswordHash string    `json:"password_hash"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type fileData struct {
	Version int    `json:"version"`
	Users   []User `json:"users"`
}

// Store 是账号文件的读写入口。文件默认 0600，写入用临时文件 + rename，避免半截 JSON。
type Store struct {
	path string
	mu   sync.Mutex
}

// OpenStore 打开账号文件。文件不存在视为"尚未初始化"，不算错误；
// 文件存在但无法解析则返回错误（宁可拒绝启动，也不要带着坏账号库跑）。
func OpenStore(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("账号文件路径为空")
	}
	s := &Store{path: path}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	if _, err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// Path 返回账号文件路径。
func (s *Store) Path() string { return s.path }

// HasUsers 判断是否已经初始化过至少一个账号。
func (s *Store) HasUsers() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.load()
	return err == nil && len(d.Users) > 0
}

// Count 返回账号数。
func (s *Store) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.load()
	if err != nil {
		return 0
	}
	return len(d.Users)
}

// CreateFirst 创建第一个账号；已有账号时返回 ErrAlreadyInitialized。
func (s *Store) CreateFirst(username, password string) (*User, error) {
	username = strings.TrimSpace(username)
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := ValidatePassword(password); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.load()
	if err != nil {
		return nil, err
	}
	if len(d.Users) > 0 {
		return nil, ErrAlreadyInitialized
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	u := User{Username: username, PasswordHash: hash, CreatedAt: now, UpdatedAt: now}
	d.Version = 1
	d.Users = append(d.Users, u)
	if err := s.save(d); err != nil {
		return nil, err
	}
	return &u, nil
}

// ChangePassword 校验当前密码后更新为新密码。只允许已存在的账号调用。
func (s *Store) ChangePassword(username, oldPassword, newPassword string) error {
	if err := ValidatePassword(newPassword); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.load()
	if err != nil {
		return err
	}
	for i := range d.Users {
		if d.Users[i].Username != username {
			continue
		}
		if !VerifyPassword(d.Users[i].PasswordHash, oldPassword) {
			return ErrInvalidOldPassword
		}
		hash, err := HashPassword(newPassword)
		if err != nil {
			return err
		}
		d.Users[i].PasswordHash = hash
		d.Users[i].UpdatedAt = time.Now().UTC()
		return s.save(d)
	}
	return fmt.Errorf("账号 %q 不存在", username)
}

// Verify 校验用户名与密码。未知用户也会走一次哈希（固定假 hash），
// 避免通过响应时间枚举账号是否存在。
func (s *Store) Verify(username, password string) (User, bool) {
	s.mu.Lock()
	d, err := s.load()
	s.mu.Unlock()
	if err != nil {
		return User{}, false
	}
	for _, u := range d.Users {
		if u.Username != username {
			continue
		}
		if VerifyPassword(u.PasswordHash, password) {
			return u, true
		}
		return User{}, false
	}
	// 未知用户：消耗与真实校验相当的时间
	VerifyPassword(dummyHash(), password)
	return User{}, false
}

var (
	dummyOnce sync.Once
	dummyVal  string
)

func dummyHash() string {
	dummyOnce.Do(func() {
		h, err := HashPassword("secops-dummy-password-for-timing")
		if err != nil {
			h = ""
		}
		dummyVal = h
	})
	return dummyVal
}

// ValidateUsername 校验用户名规则。
func ValidateUsername(username string) error {
	if !usernameRE.MatchString(username) {
		return fmt.Errorf("用户名需为 3..32 位字母、数字、下划线、点或连字符，且以字母/数字开头")
	}
	return nil
}

// ValidatePassword 校验密码强度下限。上限用于避免超长输入拖慢哈希。
func ValidatePassword(password string) error {
	if len(password) < 10 {
		return fmt.Errorf("密码至少 10 个字符")
	}
	if len(password) > 128 {
		return fmt.Errorf("密码不能超过 128 个字符")
	}
	return nil
}

func (s *Store) load() (*fileData, error) {
	d := &fileData{Version: 1}
	b, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return d, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return d, nil
	}
	if err := json.Unmarshal(b, d); err != nil {
		return nil, fmt.Errorf("账号文件解析失败 %s: %w", s.path, err)
	}
	for _, u := range d.Users {
		if err := ValidateUsername(u.Username); err != nil {
			return nil, fmt.Errorf("账号文件包含非法用户名 %q: %w", u.Username, err)
		}
		if u.PasswordHash == "" {
			return nil, fmt.Errorf("账号 %q 缺少密码哈希", u.Username)
		}
	}
	return d, nil
}

func (s *Store) save(d *fileData) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("创建账号目录失败: %w", err)
	}
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".web-users-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, s.path)
}
