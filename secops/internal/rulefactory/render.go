package rulefactory

import (
	"fmt"
	"strings"
	"time"

	"secops/internal/f2b"
)

// banaction 选择：
//   - shadow（影子期）用 fail2ban 自带的 dummy action：照常匹配与记录，但不真的封禁；
//   - live 用 nftables-multiport：由 fail2ban 自己写 nft 集合，不依赖 secopsd。
const (
	BanActionShadow = "dummy"
	BanActionLive   = "nftables-multiport"
	// BanBackend 显式按文件读取日志。
	//
	// Debian/Ubuntu 的 defaults-debian.conf 把全局 backend 设成 systemd，
	// 此时 jail 的 logpath 完全不生效（只读 journal），AI 工厂按文件日志生成的
	// 规则会永远命中 0 条。这里固定 polling，保证 logpath 真的被读。
	BanBackend = "polling"
)

// RenderFilter 渲染 fail2ban filter.d/<name>.conf 的内容。
func RenderFilter(d Draft) string {
	var b strings.Builder
	b.WriteString("# 由 secops AI 规则工厂生成；未经人工确认不会生效\n")
	b.WriteString("[Definition]\n")
	b.WriteString("failregex = " + d.FailRegex + "\n")
	if d.IgnoreRegex != "" {
		b.WriteString("ignoreregex = " + d.IgnoreRegex + "\n")
	} else {
		b.WriteString("ignoreregex =\n")
	}
	b.WriteString("datepattern = " + d.DatePattern + "\n")
	return b.String()
}

// RenderJail 渲染 jail.d/<name>.local。
//
// now 由调用方传入以便单测可复现；banAction 为空时使用 shadow 的 dummy。
func RenderJail(d Draft, banAction string, now time.Time) (string, error) {
	if banAction == "" {
		banAction = BanActionShadow
	}
	return f2b.Render(f2b.Params{
		Name: d.Name, Filter: d.Name, LogPath: d.LogPath,
		MaxRetry: d.Jail.MaxRetry, FindTime: d.Jail.FindTime, BanTime: d.Jail.BanTime,
		Port: d.Jail.Port, Action: banAction, Backend: BanBackend, Enabled: true,
	}, now.UTC().Format(time.RFC3339))
}

// RenderNFTPreview 输出一段"人类可读的 nft 侧说明"。
//
// 本批不直接生成 nft 语句：fail2ban 命中后由 banaction=nftables-multiport 写入
// 它自己的 nft 集合。这里只把"最终会落到 nft 的语义"写清楚，供人工审阅，
// 同时明确该文本不会被执行。
func RenderNFTPreview(d Draft) string {
	return fmt.Sprintf(`# nft 侧说明（仅预览，不会被执行）
# fail2ban jail %s 在影子期使用 banaction=%s（只记录不封禁）；
# promote 后使用 banaction=%s，由 fail2ban 把 <HOST> 写入它自己的 nftables 集合。
# 本工具不直接执行 nft，也不调用 secops fw apply。
`, d.Name, BanActionShadow, BanActionLive)
}
