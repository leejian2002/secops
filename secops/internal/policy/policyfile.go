// policyfile.go：把人写的策略文件纳入"变更事务"。
//
// 背景：CLI 的 fw apply 直接读 policy/fw.json，超时回滚只恢复内核，文件仍是新的。
// Web 管理台要"保存并应用"，如果也这样，回滚后文件与内核就会长期不一致。
// 这里在应用成功后把旧文件备份进本次快照目录；policy.Rollback 成功恢复内核后，
// 若快照里有备份，就把 fw.json 一并恢复。非策略编辑产生的快照没有备份文件，
// Rollback 行为保持不变。

package policy

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"secops/internal/config"
	"secops/internal/netutil"
)

const (
	// BasePolicyName 是人写的策略文件名（位于 PolicyDir 下）。
	BasePolicyName = "fw.json"
	// policyBackupName 是应用策略前的旧文件备份（位于快照目录）。
	policyBackupName = "policy.before.json"
	// policyAbsentName 标记"应用前策略文件不存在"，回滚时删除新建文件。
	policyAbsentName = "policy.absent"
)

// BasePolicyPath 返回人的策略文件路径。
func BasePolicyPath(policyDir string) string { return filepath.Join(policyDir, BasePolicyName) }

// LoadAllowCIDRs 读取合并策略里的允许名单 CIDR（兼容旧版 Allow 与新版 AllowEntries），
// 返回解析后的前缀列表。文件不存在或解析失败时返回 nil（调用方按"无白名单"处理）。
func LoadAllowCIDRs(policyDir string) []netip.Prefix {
	spec, err := LoadMerged(BasePolicyPath(policyDir), "")
	if err != nil {
		return nil
	}
	var cidrs []string
	cidrs = append(cidrs, spec.Allow...)
	for _, e := range spec.AllowEntries {
		cidrs = append(cidrs, e.CIDRs...)
	}
	ps, err := netutil.ParseList(cidrs)
	if err != nil {
		return nil
	}
	return ps
}

// WriteBasePolicy 原子写入策略文件（0600）。
// 调用方必须先通过 Compile 校验；这里只负责落盘。
func WriteBasePolicy(paths config.Paths, data []byte) error {
	body := bytes.TrimSpace(data)
	if len(body) == 0 {
		return fmt.Errorf("策略内容为空")
	}
	if err := os.MkdirAll(paths.PolicyDir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(paths.PolicyDir, ".fw.json-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	buf := make([]byte, 0, len(body)+1)
	buf = append(buf, body...)
	buf = append(buf, '\n')
	if _, err := tmp.Write(buf); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return err
	}
	return os.Rename(name, BasePolicyPath(paths.PolicyDir))
}

// BackupBasePolicy 把当前 policy/fw.json 复制进快照目录，供回滚恢复。
// 文件不存在时写一个 absent 标记，回滚时删除本次新建的文件。
func BackupBasePolicy(paths config.Paths, snapshotID string) error {
	id, err := safeSnapshotID(snapshotID)
	if err != nil {
		return err
	}
	dir := filepath.Join(paths.SnapDir, id)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	// 连续添加复用基线快照：policy.before.json / policy.absent 已在首次添加时写入，
	// 不要覆盖，否则回滚会恢复到"含已添加条目"的策略而非基线。
	if _, serr := os.Stat(filepath.Join(dir, policyBackupName)); serr == nil {
		return nil
	}
	if _, serr := os.Stat(filepath.Join(dir, policyAbsentName)); serr == nil {
		return nil
	}
	b, err := os.ReadFile(BasePolicyPath(paths.PolicyDir))
	if os.IsNotExist(err) {
		return os.WriteFile(filepath.Join(dir, policyAbsentName), []byte("absent\n"), 0o600)
	}
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, policyBackupName), b, 0o600)
}

// restoreBasePolicy 在回滚时恢复策略文件。返回是否真的恢复了文件。
func restoreBasePolicy(paths config.Paths, snapshotID string) (bool, error) {
	id, err := safeSnapshotID(snapshotID)
	if err != nil {
		return false, err
	}
	dir := filepath.Join(paths.SnapDir, id)
	if _, err := os.Stat(filepath.Join(dir, policyAbsentName)); err == nil {
		if err := os.Remove(BasePolicyPath(paths.PolicyDir)); err != nil && !os.IsNotExist(err) {
			return false, err
		}
		return true, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, policyBackupName))
	if os.IsNotExist(err) {
		// 非策略编辑产生的快照：没有备份，保持原样。
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, WriteBasePolicy(paths, b)
}

// safeSnapshotID 阻止通过 snapshot_id 做目录穿越（快照 ID 只应是时间戳）。
func safeSnapshotID(id string) (string, error) {
	if id == "" || id == "." || id == ".." || filepath.Base(id) != id {
		return "", fmt.Errorf("快照 ID 非法: %q", id)
	}
	return id, nil
}
