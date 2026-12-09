package config

// 运行时情报源设置（管理台回填）。
//
// 为什么单独存一份，而不是让 Web 去改 /etc/secops/config.json：
//  1. config.json 是 0640 root:secops 的基线文件，守护进程只有读权限；为了存一个 key
//     把整份配置改成可写，等于把一个密钥文件变成高频写目标，风险比收益大。
//  2. API Key 是机密，单独一个 0600 文件更好判定"谁该读"。
//  3. 出问题时删掉这个文件就回到基线，不用去 diff 主配置。
//
// 优先级：本文件的显式值 > config.json。config.json 里的写法仍然是"出厂默认"。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

// FeedRuntime 是单个源的管理台覆盖项。
type FeedRuntime struct {
	AuthKey string `json:"auth_key,omitempty"`
	// 指针：区分"没写"和"明确关掉"
	Enabled *bool `json:"enabled,omitempty"`
}

// RuntimeFeeds 是覆盖集合，按 feed 名字索引。
type RuntimeFeeds struct {
	Feeds map[string]FeedRuntime `json:"feeds"`
}

// RuntimeFeedsPath 返回覆盖文件路径（放在数据目录，0600）。
func RuntimeFeedsPath(stateDir string) string {
	return filepath.Join(stateDir, "intel-feeds.json")
}

// LoadRuntimeFeeds 读覆盖文件；不存在时返回空集合。
func LoadRuntimeFeeds(stateDir string) (*RuntimeFeeds, error) {
	r := &RuntimeFeeds{Feeds: map[string]FeedRuntime{}}
	b, err := os.ReadFile(RuntimeFeedsPath(stateDir))
	if err != nil {
		if os.IsNotExist(err) {
			return r, nil
		}
		return nil, err
	}
	if len(b) > 64<<10 {
		return nil, fmt.Errorf("%s 异常过大（%d 字节），拒绝加载", RuntimeFeedsPath(stateDir), len(b))
	}
	if err := json.Unmarshal(b, r); err != nil {
		return nil, fmt.Errorf("解析 %s 失败: %w", RuntimeFeedsPath(stateDir), err)
	}
	if r.Feeds == nil {
		r.Feeds = map[string]FeedRuntime{}
	}
	return r, nil
}

// Save 原子写入（临时文件 + rename），权限固定 0600。
func (r *RuntimeFeeds) Save(stateDir string) error {
	if r.Feeds == nil {
		r.Feeds = map[string]FeedRuntime{}
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return err
	}
	dst := RuntimeFeedsPath(stateDir)
	tmp := dst + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// ApplyRuntimeFeeds 把覆盖值合进配置。必须在 Rebase 之后调用，否则数据目录还没定下来。
func (c *Config) ApplyRuntimeFeeds(stateDir string) error {
	r, err := LoadRuntimeFeeds(stateDir)
	if err != nil {
		// 覆盖文件坏了不该拦住整个程序启动，但也不能静默：报错让人修。
		return err
	}
	for i := range c.Intel.Feeds {
		rt, ok := r.Feeds[c.Intel.Feeds[i].Name]
		if !ok {
			continue
		}
		if rt.AuthKey != "" {
			c.Intel.Feeds[i].AuthKey = rt.AuthKey
		}
		if rt.Enabled != nil {
			c.Intel.Feeds[i].Enabled = *rt.Enabled
		}
	}
	return nil
}

// ValidateAuthKey 校验回填的 key：够长、纯可见 ASCII、不带空白。
// 不为某个厂商定制格式——今天是 40 位十六进制，明天可能改成别的。
func ValidateAuthKey(k string) error {
	if len(k) < 8 {
		return fmt.Errorf("key 太短（至少 8 位）")
	}
	if len(k) > 200 {
		return fmt.Errorf("key 过长（最多 200 位）")
	}
	for _, r := range k {
		if unicode.IsSpace(r) || r < 0x21 || r > 0x7e {
			return fmt.Errorf("key 只能是可见 ASCII 字符，不能有空格或换行")
		}
	}
	if strings.ContainsAny(k, "\"'`") {
		return fmt.Errorf("key 含引号，疑似粘错（把整行命令也贴进来了）")
	}
	return nil
}

// MaskKey 只暴露尾 4 位，用于回显与审计。
func MaskKey(k string) string {
	if k == "" {
		return ""
	}
	if len(k) <= 4 {
		return "****"
	}
	return "****" + k[len(k)-4:]
}
