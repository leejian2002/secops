package rulefactory

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"
)

// 日志脱敏上限：方案 §5.3.3 要求"最多 300 行/次"。
const (
	DefaultSampleLines = 200
	MaxSampleLines     = 300
	MaxSampleLineBytes = 500
)

var (
	reEmail       = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	reJWT         = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+`)
	reAuth        = regexp.MustCompile(`(?i)(authorization\s*:\s*)(?:bearer\s+)?\S+`)
	reSecret      = regexp.MustCompile(`(?i)((?:token|api[_-]?key|secret|password|passwd|auth|session)\s*[=:]\s*)("?)([^"&\s,}]+)("?)`)
	reToken       = regexp.MustCompile(`\b[A-Za-z0-9+/_=\-]{32,}\b`)
	reIPCandidate = regexp.MustCompile(`[0-9A-Fa-f:.]+`)
)

// SanitizeLog 把采样日志压到上限并做脱敏。
//
// 顺序很重要：先处理 JWT/邮箱/凭据，再把 IP 换成文档保留地址。
// 保留时间戳与状态码，模型仍能据此写 datepattern。
func SanitizeLog(text string, maxLines int) (string, int) {
	if maxLines <= 0 {
		maxLines = DefaultSampleLines
	}
	if maxLines > MaxSampleLines {
		maxLines = MaxSampleLines
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := make([]string, 0, maxLines)
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(out) >= maxLines {
			break
		}
		out = append(out, sanitizeLine(line))
	}
	return strings.Join(out, "\n"), len(out)
}

func sanitizeLine(line string) string {
	line = truncateUTF8(line, MaxSampleLineBytes)
	line = reJWT.ReplaceAllString(line, "<JWT>")
	line = reEmail.ReplaceAllString(line, "user@example.com")
	line = reAuth.ReplaceAllString(line, "$1<MASKED>")
	line = reSecret.ReplaceAllString(line, "$1$2<MASKED>$4")
	line = sanitizeIPs(line)
	// UUID 若先被 reToken 吃掉会变成笼统的 <TOKEN>；先单独标注，便于模型识别。
	line = tplUUID.ReplaceAllString(line, "<UUID>")
	line = reToken.ReplaceAllString(line, "<TOKEN>")
	return line
}

// sanitizeIPs 用 netip 校验候选 token，避免把时间戳（12:34:56）误判成 IPv6。
func sanitizeIPs(line string) string {
	return reIPCandidate.ReplaceAllStringFunc(line, func(tok string) string {
		if addr, err := netip.ParseAddr(tok); err == nil {
			return ipPlaceholder(addr)
		}
		// 处理 "1.2.3.4:443"：候选整体不是合法地址，但主机部分是。
		if h, p, ok := strings.Cut(tok, ":"); ok && !strings.Contains(p, ":") && isDigits(p) {
			if addr, err := netip.ParseAddr(h); err == nil && addr.Is4() {
				return ipPlaceholder(addr) + ":" + p
			}
		}
		return tok
	})
}

func ipPlaceholder(a netip.Addr) string {
	if a.Is4() {
		return "198.51.100.7"
	}
	return "2001:db8::1"
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	b := []byte(s[:maxBytes])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b) + "…"
}
