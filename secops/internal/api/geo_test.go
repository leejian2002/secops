package api

import (
	"os"
	"path/filepath"
	"testing"

	"secops/internal/config"
)

// 在线下载固定写 managed；auto 模式必须在下载后优先用 managed，
// 否则会出现"下载成功但界面仍显示未装库"（见 2026-12-11 dev-122 反馈）。
func TestGeoStatusPrefersManagedLibraryInAuto(t *testing.T) {
	s := newSettingsTestServer(t)
	s.Cfg.Geo.Source = "auto"
	local := filepath.Join(t.TempDir(), "dbip-city-lite.csv")
	s.Cfg.Geo.DataFile = local // 不存在

	managed := config.GeoDataFile(s.Paths.StateDir)
	if err := os.MkdirAll(filepath.Dir(managed), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managed, []byte("first_ip,last_ip\n1.0.0.0,1.0.0.255\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	v := s.geoStatusView()
	if !v.ManagedPresent || v.ManagedSize == 0 {
		t.Fatalf("应识别在线库: %+v", v)
	}
	if v.DataFile != managed {
		t.Fatalf("auto 模式下载后应优先 managed，实际 %q（managed=%q）", v.DataFile, managed)
	}
	if !v.Present || v.SizeBytes == 0 {
		t.Fatalf("下载后应显示已装库: %+v", v)
	}
	if v.LocalFile != local {
		t.Fatalf("本地库路径应单独回显，实际 %q", v.LocalFile)
	}

	// 本地库存在、managed 不存在时（未下载），auto 仍应回退到本地库。
	os.Remove(managed)
	if err := os.WriteFile(local, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	v = s.geoStatusView()
	if v.DataFile != local || !v.Present {
		t.Fatalf("没有在线库时应回退本地库: %+v", v)
	}
}

func TestGeoStatusZeroByteNotPresent(t *testing.T) {
	s := newSettingsTestServer(t)
	s.Cfg.Geo.Source = "maxmind"
	managed := config.GeoDataFile(s.Paths.StateDir)
	if err := os.MkdirAll(filepath.Dir(managed), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managed, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	v := s.geoStatusView()
	if v.Present || v.ManagedPresent {
		t.Fatalf("0 字节库不能显示为已装库: %+v", v)
	}
}

func TestGeoStatusLocalSourceUsesLocalFile(t *testing.T) {
	s := newSettingsTestServer(t)
	s.Cfg.Geo.Source = "local"
	local := filepath.Join(t.TempDir(), "custom.csv")
	if err := os.WriteFile(local, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	s.Cfg.Geo.DataFile = local
	v := s.geoStatusView()
	if v.DataFile != local || !v.Present {
		t.Fatalf("local 模式应使用本地库: %+v", v)
	}
}
