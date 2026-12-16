package f2b

// remove.go 实现"从列表删除模板"的落盘部分：移除 jail.d/<name>.local
// （自建规则同时移除 filter.d/<filter>.conf），再做一次 -t 校验与 reload；
// 校验失败会把文件恢复回去，避免删一个模板把整份 fail2ban 配置带崩。

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RemoveOptions 描述一次删除。
type RemoveOptions struct {
	FilterDir string
	JailDir   string
	// FilterText 非空时，只有 filter.d 里的文件内容与它完全一致才删除，
	// 避免把发行版自带（或别人维护）的同名 filter 删掉。
	FilterText string
	Reload     bool
}

// RemoveResult 是删除结果。
type RemoveResult struct {
	Name       string   `json:"name"`
	JailPath   string   `json:"jail_path"`
	FilterPath string   `json:"filter_path,omitempty"`
	Removed    []string `json:"removed,omitempty"`
	Tested     bool     `json:"tested"`
	Reloaded   bool     `json:"reloaded"`
	Output     string   `json:"output,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
}

// Remove 删除一个 jail（及可能由本工具写入的 filter），校验失败自动恢复。
func Remove(p Params, o RemoveOptions) (RemoveResult, error) {
	if !nameRe.MatchString(p.Name) {
		return RemoveResult{}, fmt.Errorf("jail 名非法: %q", p.Name)
	}
	if o.JailDir == "" {
		return RemoveResult{}, fmt.Errorf("jail_dir 未配置")
	}
	res := RemoveResult{
		Name:     p.Name,
		JailPath: filepath.Join(o.JailDir, p.Name+".local"),
	}
	backups := map[string]*fileBackup{}
	restoreAll := func() {
		for path, old := range backups {
			if old.exists {
				_ = writeAtomic(path, old.data, old.mode)
			}
		}
	}
	removeFile := func(path string) error {
		if path == "" {
			return nil
		}
		if _, err := os.Stat(path); err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		old, err := readBackup(path)
		if err != nil {
			return err
		}
		backups[path] = old
		if err := os.Remove(path); err != nil {
			return err
		}
		res.Removed = append(res.Removed, path)
		return nil
	}

	if err := removeFile(res.JailPath); err != nil {
		return res, err
	}
	if text := strings.TrimSpace(o.FilterText); text != "" && o.FilterDir != "" {
		fp := filepath.Join(o.FilterDir, p.Filter+".conf")
		if cur, err := os.ReadFile(fp); err == nil && string(cur) == o.FilterText {
			res.FilterPath = fp
			if err := removeFile(fp); err != nil {
				restoreAll()
				return res, err
			}
		}
	}
	if len(res.Removed) == 0 {
		res.Warnings = append(res.Warnings, "没有找到需要删除的 jail/filter 文件（可能本来就没启用）")
		return res, nil
	}

	// -t 先过一遍：删文件通常只会让配置更少，但手写 jail.d 里可能有引用它的内容。
	if Available() {
		out, err := client("-t")
		res.Output = strings.TrimSpace(out)
		res.Tested = err == nil
		if err != nil {
			restoreAll()
			return res, fmt.Errorf("删除后 fail2ban 配置校验失败，已恢复原文件: %w", err)
		}
		if !o.Reload {
			return res, nil
		}
		// 运行中的 jail 要先停掉：它不在新配置里了，仅 reload 不保证回收 nft 集合。
		if _, err := client("stop", p.Name); err == nil {
			res.Output = strings.TrimSpace(res.Output + "\n已停止运行中的 jail " + p.Name)
		}
		out, err = client("reload")
		if err != nil {
			res.Warnings = append(res.Warnings, "reload 失败（fail2ban 可能没在运行）：文件已删除，启动/重载后生效")
			return res, nil
		}
		res.Reloaded = true
		res.Output = strings.TrimSpace(res.Output + "\n" + out)
	}
	return res, nil
}
