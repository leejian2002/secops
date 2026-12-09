// Package auth 提供 Web 管理台的本地账号、密码哈希、会话与登录限流。
//
// 约束：项目不引入 cgo 与外部密码库，密码哈希用标准库实现的 PBKDF2-HMAC-SHA256；
// 存储只保留 hash（含随机 salt 与迭代次数），任何日志/接口都不回显明文密码。
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

const (
	// hashPrefix 是存储格式前缀，便于以后无歧义地升级算法。
	hashPrefix = "pbkdf2-sha256"
	// DefaultIterations 取 OWASP 对 PBKDF2-HMAC-SHA256 的建议量级。
	DefaultIterations = 600000
	// minIterations 拒绝被手工改小的 hash（防止绕过成本）。
	minIterations = 100000
	// maxIterations 防止畸形文件把登录拖成拒绝服务。
	maxIterations = 5000000
	saltLen       = 16
	keyLen        = 32
)

// hashIterations 允许测试调低成本；生产固定使用 DefaultIterations。
var hashIterations = DefaultIterations

// HashPassword 生成可存储的密码哈希。
//
// 格式: pbkdf2-sha256$<iterations>$<salt-base64url>$<key-base64url>
func HashPassword(password string) (string, error) {
	return hashPassword(password, hashIterations)
}

func hashPassword(password string, iterations int) (string, error) {
	if iterations < minIterations || iterations > maxIterations {
		return "", fmt.Errorf("PBKDF2 迭代次数超出范围: %d", iterations)
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("生成随机 salt 失败: %w", err)
	}
	key := pbkdf2SHA256([]byte(password), salt, iterations, keyLen)
	enc := base64.RawURLEncoding
	return fmt.Sprintf("%s$%d$%s$%s", hashPrefix, iterations, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// VerifyPassword 按存储格式校验密码。编码损坏时返回 false，不区分"密码错"与"记录坏"。
func VerifyPassword(encoded, password string) bool {
	iter, salt, want, ok := parseHash(encoded)
	if !ok {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func parseHash(encoded string) (iterations int, salt, key []byte, ok bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != hashPrefix {
		return 0, nil, nil, false
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations < minIterations || iterations > maxIterations {
		return 0, nil, nil, false
	}
	salt, err = base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return 0, nil, nil, false
	}
	key, err = base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return 0, nil, nil, false
	}
	return iterations, salt, key, true
}

// pbkdf2SHA256 是 RFC 8018 定义的 PBKDF2，PRF 固定为 HMAC-SHA256。
// 只依赖标准库，避免为密码哈希增加第三方依赖。
func pbkdf2SHA256(password, salt []byte, iterations, length int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	blocks := (length + hashLen - 1) / hashLen
	dk := make([]byte, 0, blocks*hashLen)
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)
	var idx [4]byte
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		idx[0] = byte(block >> 24)
		idx[1] = byte(block >> 16)
		idx[2] = byte(block >> 8)
		idx[3] = byte(block)
		prf.Write(idx[:])
		u = prf.Sum(u[:0])
		copy(t, u)
		for n := 2; n <= iterations; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for i := range t {
				t[i] ^= u[i]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:length]
}
