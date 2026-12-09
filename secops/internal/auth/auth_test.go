package auth

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	// 测试用最低允许迭代次数，避免 -race 下把 CI 拖到几十秒；
	// 生产仍使用 DefaultIterations（600000）。
	hashIterations = minIterations
	os.Exit(m.Run())
}

func TestPBKDF2SHA256Vectors(t *testing.T) {
	// RFC 7914 §11 中 PBKDF2-HMAC-SHA256 的公开测试向量（dkLen=32 为前 32 字节）。
	cases := []struct {
		iter int
		want string
	}{
		{1, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"},
		{2, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"},
	}
	for _, c := range cases {
		got := pbkdf2SHA256([]byte("password"), []byte("salt"), c.iter, 32)
		if hex.EncodeToString(got) != c.want {
			t.Fatalf("iter=%d got %x want %s", c.iter, got, c.want)
		}
	}
}

func TestHashVerifyRoundTrip(t *testing.T) {
	encoded, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, hashPrefix+"$") {
		t.Fatalf("哈希格式不对: %s", encoded)
	}
	if strings.Contains(encoded, "correct horse") {
		t.Fatal("哈希里不应出现明文密码")
	}
	if !VerifyPassword(encoded, "correct horse battery staple") {
		t.Fatal("正确密码应校验通过")
	}
	if VerifyPassword(encoded, "correct horse battery stapl3") {
		t.Fatal("错误密码不应校验通过")
	}
	if VerifyPassword("garbage", "x") {
		t.Fatal("损坏的编码不应校验通过")
	}

	// 同一密码两次哈希应因随机 salt 不同而不同
	again, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if encoded == again {
		t.Fatal("两次哈希结果不应相同（salt 随机）")
	}
}

func TestChangePassword(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateFirst("admin", "old-password-123"); err != nil {
		t.Fatal(err)
	}
	if err := st.ChangePassword("admin", "wrong-password", "new-password-456"); err != ErrInvalidOldPassword {
		t.Fatalf("旧密码错误应返回 ErrInvalidOldPassword，实际 %v", err)
	}
	if err := st.ChangePassword("admin", "old-password-123", "short"); err == nil {
		t.Fatal("新密码过短应被拒绝")
	}
	if err := st.ChangePassword("admin", "old-password-123", "new-password-456"); err != nil {
		t.Fatalf("改密应成功: %v", err)
	}
	if _, ok := st.Verify("admin", "old-password-123"); ok {
		t.Fatal("旧密码不应再能登录")
	}
	if _, ok := st.Verify("admin", "new-password-456"); !ok {
		t.Fatal("新密码应能登录")
	}
	if err := st.ChangePassword("ghost", "x", "new-password-456"); err == nil {
		t.Fatal("不存在的账号应报错")
	}
}

func TestValidateCredentials(t *testing.T) {
	good := []string{"admin", "ops.1", "a_b-c", "user123"}
	for _, u := range good {
		if err := ValidateUsername(u); err != nil {
			t.Errorf("%q 应合法: %v", u, err)
		}
	}
	bad := []string{"", "ab", "-admin", "admin space", "admin/1", strings.Repeat("a", 33)}
	for _, u := range bad {
		if err := ValidateUsername(u); err == nil {
			t.Errorf("%q 应非法", u)
		}
	}
	if err := ValidatePassword("123456789"); err == nil {
		t.Error("9 位密码应被拒绝")
	}
	if err := ValidatePassword("1234567890"); err != nil {
		t.Errorf("10 位密码应通过: %v", err)
	}
}

func TestStoreCreateFirstAndVerify(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "web", "users.json")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.HasUsers() || st.Count() != 0 {
		t.Fatal("新账号库应为空")
	}
	u, err := st.CreateFirst("admin", "a-strong-password")
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "admin" {
		t.Fatalf("用户名不对: %s", u.Username)
	}
	if !st.HasUsers() || st.Count() != 1 {
		t.Fatal("创建后应有一个账号")
	}
	if _, err := st.CreateFirst("other", "another-strong-pass"); err != ErrAlreadyInitialized {
		t.Fatalf("第二次初始化应返回 ErrAlreadyInitialized，实际 %v", err)
	}

	// 重新打开（模拟进程重启）
	st2, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st2.Verify("admin", "a-strong-password"); !ok {
		t.Fatal("正确密码应通过")
	}
	if _, ok := st2.Verify("admin", "wrong-password-1"); ok {
		t.Fatal("错误密码不应通过")
	}
	if _, ok := st2.Verify("nobody", "a-strong-password"); ok {
		t.Fatal("未知用户不应通过")
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("账号文件权限应为 0600，实际 %o", fi.Mode().Perm())
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "a-strong-password") {
		t.Fatal("账号文件里不应出现明文密码")
	}
}

func TestOpenStoreRejectsMalformed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if err := os.WriteFile(path, []byte(`{"users":[{"username":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(path); err == nil {
		t.Fatal("缺少密码哈希的账号文件应报错")
	}
	if err := os.WriteFile(path, []byte(`not-json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(path); err == nil {
		t.Fatal("坏 JSON 应报错")
	}
}

func TestSessionLifecycle(t *testing.T) {
	m := NewSessionManager(40 * time.Millisecond)
	s, err := m.Create("admin", "127.0.0.1:1234", "test-agent")
	if err != nil {
		t.Fatal(err)
	}
	if s.ID == "" || s.CSRF == "" {
		t.Fatal("会话 ID 与 CSRF 令牌都不能为空")
	}
	if s.CSRF == s.ID {
		t.Fatal("CSRF 令牌不能与会话 ID 相同")
	}
	got, ok := m.Get(s.ID)
	if !ok || got.User != "admin" {
		t.Fatal("刚创建的会话应可读取")
	}
	m.Delete(s.ID)
	if _, ok := m.Get(s.ID); ok {
		t.Fatal("删除后不应再读到会话")
	}

	s2, err := m.Create("admin", "", "")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if _, ok := m.Get(s2.ID); ok {
		t.Fatal("过期会话应失效")
	}
}

func TestLimiterLocksAndResets(t *testing.T) {
	l := NewLimiter(3, 80*time.Millisecond)
	user, ip := "admin", "127.0.0.1"
	if blocked, _ := l.Blocked(user, ip); blocked {
		t.Fatal("初始不应被限流")
	}
	l.Fail(user, ip)
	l.Fail(user, ip)
	if blocked, _ := l.Blocked(user, ip); blocked {
		t.Fatal("两次失败不应触发限流")
	}
	l.Fail(user, ip)
	blocked, wait := l.Blocked(user, ip)
	if !blocked || wait <= 0 {
		t.Fatal("达到阈值应触发限流")
	}
	// 换用户名也挡不住同一 IP
	if blocked, _ := l.Blocked("other", ip); !blocked {
		t.Fatal("同一 IP 也应被限流")
	}
	time.Sleep(100 * time.Millisecond)
	if blocked, _ := l.Blocked(user, ip); blocked {
		t.Fatal("窗口过后应解除限流")
	}

	l2 := NewLimiter(2, time.Minute)
	l2.Fail(user, ip)
	l2.Fail(user, ip)
	if blocked, _ := l2.Blocked(user, ip); !blocked {
		t.Fatal("应触发限流")
	}
	l2.Reset(user)
	if blocked, _ := l2.Blocked(user, ip); !blocked {
		t.Fatal("Reset 只清用户名，IP 仍应在限流中")
	}
}

func TestStoreFileShape(t *testing.T) {
	// 保证落盘结构可被未来版本识别（version 字段）。
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	st, _ := OpenStore(path)
	if _, err := st.CreateFirst("admin", "a-strong-password"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var d fileData
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if d.Version != 1 || len(d.Users) != 1 {
		t.Fatalf("账号文件结构不对: %+v", d)
	}
}
