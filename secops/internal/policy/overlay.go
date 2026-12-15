// overlay.go：机器可写的策略增量层。
//
// 为什么不让程序直接改 policy/fw.json：那份文件是人的声明，含 _comment、排版与顺序。
// 反序列化再序列化会丢掉未知键（注释）并重排字段，等于毁掉人的可读性。
// 因此把"接受建议"的结果写进独立 overlay.json，编译时叠加：
//
//	最终策略 = base(fw.json) ⊕ overlay.json
//
// overlay 只允许追加三类增量：deny_ports、allow_ports、docker 网桥；不允许改 allow_only 等开关，
// 避免一次误点把整机切成严格白名单。
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// OverlayName 是增量文件名（位于 PolicyDir 下）。
const OverlayName = "overlay.json"

// Overlay 是机器管理的增量。字段刻意少，且只做"加严"方向。
type Overlay struct {
	Version     int             `json:"version"`
	UpdatedAt   time.Time       `json:"updated_at"`
	DenyPorts   []PortDenySpec  `json:"deny_ports,omitempty"`
	AllowPorts  []PortAllowSpec `json:"allow_ports,omitempty"`
	ExtraIfaces []string        `json:"extra_ifaces,omitempty"`
	// DropIfaces 是"从编译视图里减掉的网桥"（只允许减掉主机上已不存在的 docker 网桥）。
	// 人的 fw.json 不被修改；overlay 表达的是"编译时视同不存在"。
	DropIfaces []string `json:"drop_ifaces,omitempty"`
	// EnableDocker 表示"已确认要把容器流量纳入 forward 治理"
	EnableDocker bool `json:"enable_docker,omitempty"`
	// DenyForwardPorts 让 deny_ports 同时覆盖容器发布端口（DNAT 后走 forward）。
	// 用指针区分"未写"（沿用策略文件，默认 false）与显式开关。
	DenyForwardPorts *bool `json:"deny_forward_ports,omitempty"`
	// Origins 记录每条增量由哪个建议/操作产生，便于审计回溯
	Origins []string `json:"origins,omitempty"`
}

// OverlayPath 返回 overlay 的默认路径。
func OverlayPath(policyDir string) string { return filepath.Join(policyDir, OverlayName) }

// LoadOverlay 读取增量；文件不存在时返回空 Overlay（不是错误）。
func LoadOverlay(path string) (Overlay, error) {
	var ov Overlay
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Overlay{Version: 1}, nil
		}
		return ov, err
	}
	if len(b) == 0 {
		return Overlay{Version: 1}, nil
	}
	if err := json.Unmarshal(b, &ov); err != nil {
		return ov, fmt.Errorf("overlay.json 解析失败（拒绝静默丢弃增量）: %w", err)
	}
	if ov.Version == 0 {
		ov.Version = 1
	}
	return ov, nil
}

// SaveOverlay 原子写增量（0600）。
func SaveOverlay(path string, ov Overlay) error {
	ov.Version = 1
	ov.UpdatedAt = time.Now().UTC()
	b, err := json.MarshalIndent(ov, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ApplyOverlay 把增量叠加到人的策略上。返回的新 Spec 与入参不共享切片。
func ApplyOverlay(spec Spec, ov Overlay) Spec {
	out := spec
	out.AllowPorts = append(append([]PortAllowSpec{}, spec.AllowPorts...), ov.AllowPorts...)
	out.DenyPorts = append(append([]PortDenySpec{}, spec.DenyPorts...), ov.DenyPorts...)
	if ov.EnableDocker {
		out.Docker.Enabled = true
	}
	if ov.DenyForwardPorts != nil {
		out.Docker.DenyForwardPorts = *ov.DenyForwardPorts
	}
	if len(ov.ExtraIfaces) > 0 || len(ov.DropIfaces) > 0 {
		drop := map[string]bool{}
		for _, i := range ov.DropIfaces {
			drop[i] = true
		}
		seen := map[string]bool{}
		var ifs []string
		for _, i := range append(append([]string{}, spec.Docker.Ifaces...), ov.ExtraIfaces...) {
			if seen[i] || drop[i] {
				continue
			}
			seen[i] = true
			ifs = append(ifs, i)
		}
		out.Docker.Ifaces = ifs
		// 有网桥却没有开启 docker 段等于"配了不用"，这里顺手打开，语义与建议文案一致
		if len(ifs) > 0 {
			out.Docker.Enabled = true
		}
	}
	return out
}

// LoadMerged 读 base 策略并叠加 overlay。overlayPath 为空时按 PolicyDir 推导。
func LoadMerged(basePath, overlayPath string) (Spec, error) {
	spec, err := Load(basePath)
	if err != nil {
		return spec, err
	}
	if overlayPath == "" {
		overlayPath = OverlayPath(filepath.Dir(basePath))
	}
	ov, err := LoadOverlay(overlayPath)
	if err != nil {
		return spec, err
	}
	return ApplyOverlay(spec, ov), nil
}
