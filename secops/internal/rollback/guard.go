// Package rollback 实现"危险变更的限时确认 + 超时自动回滚"。
//
// 模型参考 iptables-apply：应用新规则后开始倒计时，管理员确认才落盘为正式状态，
// 未确认（例如规则把自己挡在门外了）则自动恢复上一版。
//
// 关键正确性约束：pending 状态必须落盘。否则进程被杀/机器重启后倒计时丢失，
// 系统就会永久停留在一个未经确认的规则上。
package rollback

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Pending 是一次待确认的变更。
type Pending struct {
	Token      string    `json:"token"`
	SnapshotID string    `json:"snapshot_id"`
	Table      string    `json:"table"`
	Reason     string    `json:"reason"`
	Actor      string    `json:"actor"`
	Created    time.Time `json:"created"`
	Deadline   time.Time `json:"deadline"`
}

// NewToken 生成不可预测的确认令牌。
func NewToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// WritePending 原子写入。
func WritePending(path string, p Pending) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadPending 读取；第二个返回值表示是否存在。
func ReadPending(path string) (*Pending, bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var p Pending
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, false, fmt.Errorf("pending 文件损坏: %w", err)
	}
	return &p, true, nil
}

// ClearPending 删除待确认状态（确认生效后调用）。
func ClearPending(path string) error {
	err := os.Remove(path)
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}

// Rollbacker 由调用方注入，避免本包依赖 fw（也便于测试打桩）。
type Rollbacker func(snapshotID, table string) error

// WatchOnce 若已过期且未确认，则执行回滚。返回是否发生了回滚。
//
// 用法有二：
//   - 守护进程启动时调用一次（补上"重启导致倒计时丢失"的场景）
//   - systemd-run 一次性定时器在 deadline 触发 `secops guard-watch`
func WatchOnce(path string, rb Rollbacker) (bool, string, error) {
	p, ok, err := ReadPending(path)
	if err != nil || !ok {
		if err != nil {
			return false, "", err
		}
		return false, "", nil
	}
	now := time.Now()
	if now.Before(p.Deadline) {
		// 还没到点：把剩余时长告知调用方，便于决定是否等待
		return false, fmt.Sprintf("还剩 %s 到截止", p.Deadline.Sub(now).Round(time.Second)), nil
	}
	if err := rb(p.SnapshotID, p.Table); err != nil {
		return false, p.Reason, fmt.Errorf("自动回滚失败（需要人工介入）: %w", err)
	}
	if err := ClearPending(path); err != nil {
		return true, p.Reason, err
	}
	return true, p.Reason, nil
}

// DeadlineAfter 计算确认截止时间。
func DeadlineAfter(d time.Duration) time.Time { return time.Now().Add(d) }
