// active.go 维护"当前应当生效的规则集"快照文件。
//
// 为什么需要它：nftables 规则不跨重启持久化，一次 reboot 之后内核里什么都没有。
// secopsd 若只依赖内存，重启后就只剩"看起来装了安全软件"的错觉。
// 这里把内核里的真实规则文本落盘（active.nft），守护进程启动/巡检时据此恢复。
//
// 语义约定：active.nft 是**内核当前状态**的 dump（由 nft list table 生成），
// 不是"用户想要的状态"。回滚后它会被更新为回滚后的状态，因此不会把被撤销的规则又装回去。
package fw

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ActiveNftName / ActiveMetaName 是状态文件在 StateDir 下的固定名字。
const (
	ActiveNftName  = "active.nft"
	ActiveMetaName = "active.json"
)

// ActiveMeta 记录 active.nft 的来源与关键指纹，供巡检比对。
type ActiveMeta struct {
	Table        string         `json:"table"`
	Source       string         `json:"source"` // apply|rollback|boot|sync
	SnapshotID   string         `json:"snapshot_id,omitempty"`
	AppliedAt    time.Time      `json:"applied_at"`
	DockerIfaces []string       `json:"docker_ifaces,omitempty"`
	AllowOnly    bool           `json:"allow_only"`
	Counts       map[string]int `json:"counts,omitempty"`
	SHA256       string         `json:"sha256"`
}

// SaveActive 把内核里的表 dump 到 stateDir/active.nft，并写元数据。
//
// 只在表真实存在时成功；表不存在说明当前"无规则生效"，应由调用方 ClearActive。
func SaveActive(stateDir, table, source, snapshotID string, dockerIfaces []string, allowOnly bool, counts map[string]int) (*ActiveMeta, error) {
	out, err := Exec("nft", "list", "table", "inet", table)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(out))
	m := &ActiveMeta{
		Table: table, Source: source, SnapshotID: snapshotID,
		AppliedAt: time.Now().UTC(), DockerIfaces: dockerIfaces, AllowOnly: allowOnly,
		Counts: counts, SHA256: hex.EncodeToString(sum[:]),
	}
	nftPath := filepath.Join(stateDir, ActiveNftName)
	if err := os.WriteFile(nftPath, []byte(out), 0o600); err != nil {
		return nil, err
	}
	mb, _ := json.MarshalIndent(m, "", "  ")
	// 先写临时再 rename：避免掉电留下半个 JSON 让守护进程误判
	tmp := filepath.Join(stateDir, ActiveMetaName+".tmp")
	if err := os.WriteFile(tmp, mb, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, filepath.Join(stateDir, ActiveMetaName)); err != nil {
		return nil, err
	}
	return m, nil
}

// LoadActive 读取落盘的规则文本与元数据。第二个返回值表示"有可恢复内容"。
func LoadActive(stateDir string) (string, *ActiveMeta, bool) {
	b, err := os.ReadFile(filepath.Join(stateDir, ActiveNftName))
	if err != nil || len(b) == 0 {
		return "", nil, false
	}
	var m ActiveMeta
	if mb, err := os.ReadFile(filepath.Join(stateDir, ActiveMetaName)); err == nil {
		_ = json.Unmarshal(mb, &m)
	}
	return string(b), &m, true
}

// ClearActive 在"表已不存在/已回滚到空状态"时删除落盘规则，防止下次启动把旧规则装回来。
func ClearActive(stateDir string) error {
	_ = os.Remove(filepath.Join(stateDir, ActiveMetaName))
	if err := os.Remove(filepath.Join(stateDir, ActiveNftName)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// RestoreActive 用落盘规则重建表。
//
// 传入的 text 必须是 `table inet <t> { ... }` 形式（nft list 的输出即满足），
// 这种文本可以再次被 nft -f 解析，且不带 delete 语句，天然幂等。
func RestoreActive(stateDir, table string, text string) error {
	if text == "" {
		return fmt.Errorf("无可用规则文本")
	}
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return err
	}
	p := filepath.Join(stateDir, "restore.nft")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		return err
	}
	if _, err := Exec("nft", "-f", p); err != nil {
		return fmt.Errorf("恢复规则失败: %w", err)
	}
	if !TableExists(table) {
		return fmt.Errorf("恢复后校验失败：表 inet %s 不存在", table)
	}
	return nil
}
