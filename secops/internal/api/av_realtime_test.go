// av_realtime_test.go 覆盖管理台实时监控开关的保存与校验：
// 目录必须是绝对路径、当下可用；设置只落 runtime-settings.json，不碰 config.json。
package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"secops/internal/config"
)

func TestAVRealtimeGetAndUpdate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("监控目录按 Linux 绝对路径语义校验，Windows 上跳过")
	}
	s := newSettingsTestServer(t)

	rec := getJSON(t, s.handleAVRealtime, "/api/v1/av/realtime")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var v avRealtimeView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.Enabled {
		t.Fatal("默认应未启用实时监控")
	}
	if !strings.Contains(v.Realtime.Message, "未启用") {
		t.Fatalf("未启用时应说明只跑定时扫描: %q", v.Realtime.Message)
	}

	if rec := postJSON(t, s.handleAVRealtime, `{"dirs":["relative/path"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("相对路径应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if rec := postJSON(t, s.handleAVRealtime, `{"enabled":true,"dirs":["`+missing+`"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("不存在的目录应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
	// 清掉回退链（增量/全盘/基础扫描根）才能验证"一个目录都没有"。
	s.Cfg.AV.IncrementalRoots, s.Cfg.AV.FullScanRoots, s.Cfg.AV.ScanRoots = nil, nil, nil
	if rec := postJSON(t, s.handleAVRealtime, `{"enabled":true,"dirs":[]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("没有可监控目录时应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}

	watch := t.TempDir()
	rec = postJSON(t, s.handleAVRealtime, `{"enabled":true,"dirs":["`+watch+`"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("合法目录应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !s.Cfg.AV.RealtimeEnabled || len(s.Cfg.AV.RealtimeDirs) != 1 || s.Cfg.AV.RealtimeDirs[0] != watch {
		t.Fatalf("内存配置未更新: enabled=%v dirs=%v", s.Cfg.AV.RealtimeEnabled, s.Cfg.AV.RealtimeDirs)
	}
	rt, err := config.LoadRuntimeSettings(s.Paths.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if rt.Realtime.Enabled == nil || !*rt.Realtime.Enabled || rt.Realtime.Dirs == nil ||
		len(*rt.Realtime.Dirs) != 1 || (*rt.Realtime.Dirs)[0] != watch {
		t.Fatalf("运行期设置未写入实时监控: %+v", rt.Realtime)
	}
	if _, err := os.Stat(config.RuntimeSettingsPath(s.Paths.StateDir)); err != nil {
		t.Fatalf("运行期设置文件应存在: %v", err)
	}

	// 只关开关：已配置目录要保留，下次打开不用重填。
	if rec := postJSON(t, s.handleAVRealtime, `{"enabled":false}`); rec.Code != http.StatusOK {
		t.Fatalf("关闭应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if s.Cfg.AV.RealtimeEnabled {
		t.Fatal("关闭后内存配置应同步")
	}
	if len(s.Cfg.AV.RealtimeDirs) != 1 || s.Cfg.AV.RealtimeDirs[0] != watch {
		t.Fatalf("关闭时不应清掉监控目录: %v", s.Cfg.AV.RealtimeDirs)
	}
}
