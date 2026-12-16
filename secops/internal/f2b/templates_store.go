package f2b

// templates_store.go 管理台对模板列表的本地增删改。
//
// 只落数据目录的 f2b-templates.json（0600），不回写 config.json：
//   - overrides：改过的内置模板参数（最常见是把 logpath 指到非默认目录）；
//   - custom：手工新增的模板（可带自建 filter 规则 FilterText）；
//   - removed：从列表里删除的内置模板名（jail 文件已移除，保留名单避免它又冒出来）。
//
// 删除/新增只影响"模板清单"，真正写 /etc/fail2ban 仍走启用（f2b.Apply），
// 这样每一条改动都还是"渲染 → -t 校验 → reload"的同一条路径。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// templateStoreFile 是模板增删改的落盘文件名（数据目录内）。
const templateStoreFile = "f2b-templates.json"

// TemplatePatch 是内置模板的覆盖项；指针用于区分"没改"和"显式改成零值"。
type TemplatePatch struct {
	Filter   *string `json:"filter,omitempty"`
	LogPath  *string `json:"logpath,omitempty"`
	MaxRetry *int    `json:"maxretry,omitempty"`
	FindTime *int    `json:"findtime,omitempty"`
	BanTime  *int    `json:"bantime,omitempty"`
	Port     *string `json:"port,omitempty"`
	Mode     *string `json:"mode,omitempty"`
	Action   *string `json:"action,omitempty"`
	IgnoreIP *string `json:"ignoreip,omitempty"`
	Desc     *string `json:"desc,omitempty"`
}

// CustomTemplate 是手工新增的模板。
type CustomTemplate struct {
	Params
	// FilterText 非空时随 jail 一起写 filter.d/<filter>.conf（自建规则）。
	// 留空表示复用本机已有的 filter.d/<filter>.conf。
	FilterText string `json:"filter_text,omitempty"`
}

// TemplateStore 是 f2b-templates.json 的内容。
type TemplateStore struct {
	Version int `json:"version"`
	// Overrides 只存改过的字段，内置模板参数升级后其余字段仍跟代码走。
	Overrides map[string]TemplatePatch `json:"overrides,omitempty"`
	Custom    []CustomTemplate         `json:"custom,omitempty"`
	Removed   []string                 `json:"removed,omitempty"`
}

// TemplateStorePath 返回模板设置文件路径（数据目录，0600）。
func TemplateStorePath(stateDir string) string {
	return filepath.Join(stateDir, templateStoreFile)
}

// LoadTemplateStore 读设置文件；不存在时返回空集合。
func LoadTemplateStore(stateDir string) (*TemplateStore, error) {
	s := &TemplateStore{Version: 1, Overrides: map[string]TemplatePatch{}}
	b, err := os.ReadFile(TemplateStorePath(stateDir))
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	if len(b) > 256<<10 {
		return nil, fmt.Errorf("%s 异常过大（%d 字节），拒绝加载", TemplateStorePath(stateDir), len(b))
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("解析 %s 失败: %w", TemplateStorePath(stateDir), err)
	}
	if s.Version == 0 {
		s.Version = 1
	}
	if s.Overrides == nil {
		s.Overrides = map[string]TemplatePatch{}
	}
	return s, nil
}

// Save 原子写入，权限固定 0600（模板里可能有内网日志路径）。
func (s *TemplateStore) Save(stateDir string) error {
	s.Version = 1
	if s.Overrides == nil {
		s.Overrides = map[string]TemplatePatch{}
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return err
	}
	dst := TemplateStorePath(stateDir)
	tmp, err := os.CreateTemp(stateDir, ".f2b-templates-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return err
	}
	return os.Rename(name, dst)
}

// CustomByName 查手工新增的模板。
func (s *TemplateStore) CustomByName(name string) (CustomTemplate, bool) {
	for _, c := range s.Custom {
		if c.Name == name {
			return c, true
		}
	}
	return CustomTemplate{}, false
}

// UpsertCustom 新增或替换手工模板。
func (s *TemplateStore) UpsertCustom(t CustomTemplate) {
	for i, c := range s.Custom {
		if c.Name == t.Name {
			s.Custom[i] = t
			return
		}
	}
	s.Custom = append(s.Custom, t)
}

// RemoveCustom 删除手工模板；返回是否真的删掉了。
func (s *TemplateStore) RemoveCustom(name string) bool {
	for i, c := range s.Custom {
		if c.Name == name {
			s.Custom = append(s.Custom[:i], s.Custom[i+1:]...)
			return true
		}
	}
	return false
}

// IsRemoved 判断内置模板是否已被删除。
func (s *TemplateStore) IsRemoved(name string) bool {
	for _, n := range s.Removed {
		if n == name {
			return true
		}
	}
	return false
}

// MarkRemoved 记录内置模板已删除（幂等）。
func (s *TemplateStore) MarkRemoved(name string) {
	if !s.IsRemoved(name) {
		s.Removed = append(s.Removed, name)
	}
}

// Restore 把内置模板从删除名单里恢复。
func (s *TemplateStore) Restore(name string) {
	for i, n := range s.Removed {
		if n == name {
			s.Removed = append(s.Removed[:i], s.Removed[i+1:]...)
			return
		}
	}
}

// SetOverride 记录内置模板的覆盖项。
func (s *TemplateStore) SetOverride(name string, patch TemplatePatch) {
	if s.Overrides == nil {
		s.Overrides = map[string]TemplatePatch{}
	}
	s.Overrides[name] = patch
}

// DeleteOverride 清掉覆盖项。
func (s *TemplateStore) DeleteOverride(name string) {
	delete(s.Overrides, name)
}

// TemplateSet 是"内置模板 + 本机覆盖/新增/删除"的合并结果。
type TemplateSet struct {
	Templates map[string]Params
	// FilterText 按 jail 名保存自建 filter 内容（只有自定义模板会有）。
	FilterText map[string]string
	Custom     map[string]bool
}

// MergeTemplates 合并内置模板与本地增删改。store 为 nil 时等价于只有内置模板。
func MergeTemplates(store *TemplateStore) TemplateSet {
	set := TemplateSet{
		Templates:  map[string]Params{},
		FilterText: map[string]string{},
		Custom:     map[string]bool{},
	}
	if store == nil {
		for name, p := range Templates() {
			set.Templates[name] = p
		}
		return set
	}
	for name, p := range Templates() {
		if store.IsRemoved(name) {
			continue
		}
		set.Templates[name] = ApplyPatch(p, store.Overrides[name])
	}
	for _, c := range store.Custom {
		if store.IsRemoved(c.Name) {
			continue
		}
		p := c.Params
		if p.Action == "" {
			// 与内置模板一致：显式 nftables，避免 nft/iptables 混用。
			p.Action = "nftables-multiport"
		}
		if strings.TrimSpace(p.Desc) == "" {
			p.Desc = fmt.Sprintf("自建：%s 上手动新增的规则（日志 %s）", p.Name, p.LogPath)
		}
		set.Templates[p.Name] = p
		set.Custom[p.Name] = true
		if text := strings.TrimSpace(c.FilterText); text != "" {
			set.FilterText[p.Name] = text
		}
	}
	return set
}

// ApplyPatch 把覆盖项合进模板参数。
func ApplyPatch(p Params, patch TemplatePatch) Params {
	if patch.Filter != nil {
		p.Filter = strings.TrimSpace(*patch.Filter)
	}
	if patch.LogPath != nil {
		p.LogPath = strings.TrimSpace(*patch.LogPath)
	}
	if patch.MaxRetry != nil {
		p.MaxRetry = *patch.MaxRetry
	}
	if patch.FindTime != nil {
		p.FindTime = *patch.FindTime
	}
	if patch.BanTime != nil {
		p.BanTime = *patch.BanTime
	}
	if patch.Port != nil {
		p.Port = strings.TrimSpace(*patch.Port)
	}
	if patch.Mode != nil {
		p.Mode = strings.TrimSpace(*patch.Mode)
	}
	if patch.Action != nil {
		p.Action = strings.TrimSpace(*patch.Action)
	}
	if patch.IgnoreIP != nil {
		p.IgnoreIP = strings.TrimSpace(*patch.IgnoreIP)
	}
	if patch.Desc != nil {
		p.Desc = strings.TrimSpace(*patch.Desc)
	}
	return p
}

// PatchFromParams 生成"整份参数"的覆盖项（手工新增/编辑模板时用）。
func PatchFromParams(p Params) TemplatePatch {
	filter, logPath, port, mode, action, ignore, desc := p.Filter, p.LogPath, p.Port, p.Mode, p.Action, p.IgnoreIP, p.Desc
	maxRetry, findTime, banTime := p.MaxRetry, p.FindTime, p.BanTime
	return TemplatePatch{
		Filter: &filter, LogPath: &logPath, MaxRetry: &maxRetry, FindTime: &findTime,
		BanTime: &banTime, Port: &port, Mode: &mode, Action: &action, IgnoreIP: &ignore, Desc: &desc,
	}
}

// Validate 校验手工新增的模板：参数边界复用 Params.Validate，
// 再额外要求 filter 名合法、自建规则里必须有一个 <HOST>。
func (c CustomTemplate) Validate() error {
	if err := c.Params.Validate(); err != nil {
		return err
	}
	if !nameRe.MatchString(c.Filter) {
		return fmt.Errorf("filter 名非法（只允许小写字母数字 _ . -）: %q", c.Filter)
	}
	if text := strings.TrimSpace(c.FilterText); text != "" {
		return ValidateFilterText(text)
	}
	return nil
}

// ValidateFilterText 校验自建 filter 内容：结构完整且必须有 <HOST>。
//
// 真正的语法校验交给 fail2ban-regex（回放）与 fail2ban-client -t（配置校验），
// 这里只挡住"缺 [Definition] / 缺 failregex / 没有 <HOST>"这类必然失败的写法。
func ValidateFilterText(text string) error {
	t := strings.TrimSpace(text)
	if len(t) > 16<<10 {
		return fmt.Errorf("filter 内容过长（>16 KiB）")
	}
	if strings.ContainsAny(t, "\x00\r") {
		return fmt.Errorf("filter 内容含回车或空字节")
	}
	if !strings.Contains(t, "[Definition]") {
		return fmt.Errorf("filter 内容缺少 [Definition] 段")
	}
	if !strings.Contains(t, "failregex") {
		return fmt.Errorf("filter 内容缺少 failregex")
	}
	if strings.Count(t, "<HOST>") != 1 {
		return fmt.Errorf("failregex 必须且只能包含一个 <HOST>（fail2ban 靠它确定封禁对象），当前 %d 个", strings.Count(t, "<HOST>"))
	}
	return nil
}
