package main

import (
	"os"
	"path/filepath"
	"testing"

	"secops/internal/f2b"
)

// TestSameJailState 覆盖"重复安装不该反复重启 jail"：只有「生成时间」不同要视为一致，
// 启用状态或 filter 内容变了必须判定为不一致。
func TestSameJailState(t *testing.T) {
	dir := t.TempDir()
	jailDir := filepath.Join(dir, "jail.d")
	filterDir := filepath.Join(dir, "filter.d")
	for _, d := range []string{jailDir, filterDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	p := f2b.Templates()["nginx-secops-trap"]
	text, err := f2b.Render(p, "2026-01-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jailDir, p.Name+".local"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if sameJailState(jailDir, filterDir, p) {
		t.Fatal("filter 还没写，应判定为不一致")
	}
	if err := os.WriteFile(filepath.Join(filterDir, p.Filter+".conf"), []byte(f2b.Filters()[p.Filter]), 0o644); err != nil {
		t.Fatal(err)
	}
	if !sameJailState(jailDir, filterDir, p) {
		t.Error("只有生成时间不同时应视为一致（否则每次安装都会重启 jail）")
	}

	off := p
	off.Enabled = false
	if sameJailState(jailDir, filterDir, off) {
		t.Error("启用状态不同必须判定为不一致")
	}
	if _, err := os.Stat(filepath.Join(jailDir, "missing.local")); err == nil {
		t.Fatal("测试前提错误")
	}
}
