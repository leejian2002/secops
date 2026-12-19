// engines.go 汇总三把引擎的体检结果，供管理台「扫描引擎」状态区与 CLI 共用。
package av

// EngineInventory 是 ClamAV / YARA / LMD 的当前状态。
type EngineInventory struct {
	ClamAV EngineStatus `json:"clamav"`
	YARA   YaraStatus   `json:"yara"`
	LMD    LMDStatus    `json:"lmd"`
	// Summary 是一句话结论，界面直接展示在卡片标题旁。
	Summary string `json:"summary"`
}

// Inventory 现场探测三把引擎。YARA 规则目录来自配置。
func Inventory(stateDir string, yaraDirs []string) EngineInventory {
	inv := EngineInventory{
		ClamAV: Status(),
		YARA:   YaraStatusCached(stateDir, yaraDirs),
		LMD:    DetectLMD(),
	}
	parts := []string{}
	switch inv.ClamAV.State {
	case StateReady:
		parts = append(parts, "ClamAV 可用")
	case StateClamdDown:
		parts = append(parts, "ClamAV 仅 clamscan（clamd 未运行）")
	default:
		parts = append(parts, "ClamAV 不可用")
	}
	if inv.YARA.Available && inv.YARA.CompileError == "" {
		parts = append(parts, "YARA 可用")
	} else {
		parts = append(parts, "YARA 不可用")
	}
	if inv.LMD.Available && inv.LMD.Linked > 0 {
		parts = append(parts, "LMD 签名已加载")
	} else if inv.LMD.Available {
		parts = append(parts, "LMD 待更新签名")
	} else {
		parts = append(parts, "LMD 未安装")
	}
	inv.Summary = joinNotes(parts...)
	return inv
}
