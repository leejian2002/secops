package config

import (
	"os"
	"runtime"
	"testing"
)

func TestRuntimeSettingsRoundTripAndApply(t *testing.T) {
	dir := t.TempDir()
	on, off := true, false
	at := "FRI 04:30"
	mins := 25
	roots := []string{"/srv"}
	excludes := []string{"/proc", "/sys"}
	fullRoots := []string{"/"}
	incRoots := []string{"/home", "/tmp"}
	channels := []string{"webhook"}
	host := "smtp.example.com"
	port := 587
	user := "ops"
	pass := "p@ss word"
	from := "secops@example.com"
	to := []string{"ops@example.com"}
	hook := "https://hooks.example.com/x"

	rt := &RuntimeSettings{
		Scan: ScanSettings{
			ScanRoots: &roots, ExcludeDirs: &excludes,
			FullScanEnabled: &on, FullScanAt: &at, FullScanRoots: &fullRoots,
			IncrementalEnabled: &off, IncrementalMinutes: &mins, IncrementalRoots: &incRoots,
		},
		Alert: AlertSettings{
			Channels: &channels, SMTPHost: &host, SMTPPort: &port,
			SMTPUser: &user, SMTPPassword: &pass, From: &from, To: &to, Webhook: &hook,
		},
		Geo: GeoSettings{Enabled: &off, Source: strPtr("local")},
	}
	if err := rt.Save(dir); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(RuntimeSettingsPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("运行期设置权限应为 0600，实际 %o", perm)
		}
	}

	c := Default()
	if err := c.ApplyRuntimeSettings(dir); err != nil {
		t.Fatal(err)
	}
	if c.AV.FullScanAt != at || !c.AV.FullScanEnabled || c.AV.IncrementalEnabled || c.AV.IncrementalMinutes != mins {
		t.Fatalf("扫描计划未被覆盖: %+v", c.AV)
	}
	if len(c.AV.ScanRoots) != 1 || c.AV.ScanRoots[0] != "/srv" || len(c.AV.ExcludeDirs) != 2 {
		t.Fatalf("扫描根/排除目录未被覆盖: %+v", c.AV)
	}
	if c.Notify.SMTPPassword != pass || c.Notify.SMTPHost != host || c.Notify.Webhook != hook {
		t.Fatalf("告警配置未被覆盖: %+v", c.Notify)
	}
	if len(c.AV.AlertChannels) != 1 || c.AV.AlertChannels[0] != "webhook" {
		t.Fatalf("告警通道未被覆盖: %v", c.AV.AlertChannels)
	}
	if c.GeoEnabled() || c.Geo.Source != "local" {
		t.Fatalf("GeoIP 开关/数据源未被覆盖: enabled=%v source=%q", c.GeoEnabled(), c.Geo.Source)
	}
}

func TestRuntimeSettingsMissingIsNoop(t *testing.T) {
	c := Default()
	before := c.AV.FullScanAt
	if err := c.ApplyRuntimeSettings(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if c.AV.FullScanAt != before || !c.GeoEnabled() {
		t.Fatal("没有覆盖文件时不应改变基线")
	}
}

func TestGeoDefaultsAndValidation(t *testing.T) {
	c := Default()
	if !c.GeoEnabled() {
		t.Fatal("GeoIP 默认应为开启")
	}
	if c.Geo.Source != "auto" {
		t.Fatalf("GeoIP 默认数据源应为 auto，实际 %q", c.Geo.Source)
	}
	c.Geo.Source = "bogus"
	if err := c.Validate(); err == nil {
		t.Fatal("非法 geo.source 应被拒绝")
	}
}

func strPtr(s string) *string { return &s }

// TestRuntimeSettingsGeoScopeApply 覆盖管理台改的“模式/粒度/国家/省份”四项覆盖值。
func TestRuntimeSettingsGeoScopeApply(t *testing.T) {
	dir := t.TempDir()
	on := true
	mode := "allow-only"
	gran := "province"
	countries := []string{"CN", "HK"}
	provinces := []string{"Guangdong"}
	rt := &RuntimeSettings{Geo: GeoSettings{
		Enabled: &on, Mode: &mode, Granularity: &gran, Countries: &countries, Provinces: &provinces,
	}}
	if err := rt.Save(dir); err != nil {
		t.Fatal(err)
	}
	c := Default()
	if err := c.ApplyRuntimeSettings(dir); err != nil {
		t.Fatal(err)
	}
	if !c.GeoEnabled() || c.Geo.Mode != mode || c.Geo.Granularity != gran {
		t.Fatalf("GeoIP 模式/粒度未被覆盖: %+v", c.Geo)
	}
	if len(c.Geo.Countries) != 2 || c.Geo.Countries[1] != "HK" {
		t.Fatalf("国家列表未被覆盖: %v", c.Geo.Countries)
	}
	if len(c.Geo.Provinces) != 1 || c.Geo.Provinces[0] != "Guangdong" {
		t.Fatalf("省/州列表未被覆盖: %v", c.Geo.Provinces)
	}
}
