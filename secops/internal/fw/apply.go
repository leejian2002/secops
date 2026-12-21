package fw

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ApplyOpts 控制一次应用。
type ApplyOpts struct {
	Table      string
	SnapDir    string
	DryRun     bool
	Reason     string
	// Before 非空时复用已有快照的 before 内容，跳过 nft list 读表；
	// 用于已有待确认变更时连续叠加，且回滚回到第一次添加前。
	Before string
	// SnapshotID 非空时复用该快照目录（不新建），只覆盖 new.nft/apply.nft；
	// 用于连续添加累积待确认，before.nft 与 policy.before.json 保持基线。
	SnapshotID string
	Now        time.Time
}

// Result 是一次应用的结果。
type Result struct {
	SnapshotID string         `json:"snapshot_id"`
	Table      string         `json:"table"`
	Applied    bool           `json:"applied"`
	DryRun     bool           `json:"dry_run"`
	File       string         `json:"file"`
	Counts     map[string]int `json:"counts"`
	Warnings   []string       `json:"warnings,omitempty"`
}

// SnapshotMeta 是快照元数据。
type SnapshotMeta struct {
	ID        string         `json:"id"`
	Table     string         `json:"table"`
	CreatedAt time.Time      `json:"created_at"`
	Reason    string         `json:"reason"`
	Existed   bool           `json:"existed"`
	Counts    map[string]int `json:"counts,omitempty"`
}

// Plan 只渲染不落地，用于 Web 预览与 CLI --dry-run。
func Plan(rs Ruleset) (string, error) {
	rs.DeleteFirst = TableExists(rs.Table)
	return Render(rs)
}

// Apply 执行应用：渲染 → nft -f。
//
// 失败语义：任何一步出错都返回错误，且内核里的旧规则保持不变（nft -f 是事务性的）。
// 非 dry-run 不做 nft -c 预校验——nft -f 对非法脚本会整体回滚、内核不变，
// 省去一次 nft 子进程，显著降低加黑白名单的响应时间。
func Apply(rs Ruleset, opts ApplyOpts) (Result, error) {
	res := Result{Table: opts.Table, DryRun: opts.DryRun}
	if opts.Table != "" {
		rs.Table = opts.Table
	}
	res.Table = rs.Table
	res.Counts = rs.Counts()

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rs.Generated = now

	// 连续添加时复用基线快照的 before：跳过 nft list，且回滚回到第一次添加前。
	var before string
	var existed bool
	if opts.Before != "" {
		before, existed = opts.Before, true
	} else {
		// 一次 nft list table 同时判断表是否存在并取回当前规则，
		// 避免"判断存在"和"读内容做快照"各执行一次 nft。
		before, existed = listTable(rs.Table)
	}
	rs.DeleteFirst = existed
	text, err := Render(rs)
	if err != nil {
		return res, err
	}

	if opts.DryRun {
		if err := Validate(rs); err != nil {
			res.Warnings = append(res.Warnings, "dry-run 语法校验未通过: "+err.Error())
		}
		tmp, err := os.CreateTemp("", "secops-plan-*.nft")
		if err != nil {
			return res, err
		}
		if _, err := tmp.WriteString(text); err != nil {
			tmp.Close()
			return res, err
		}
		tmp.Close()
		res.File = tmp.Name()
		res.Warnings = append(res.Warnings, "dry-run：未触碰内核，规则文件见 "+tmp.Name())
		return res, nil
	}

	// 复用已有快照（连续添加累积待确认）或新建快照。
	snapPath := filepath.Join(opts.SnapDir, opts.SnapshotID)
	if opts.SnapshotID == "" {
		id := snapshotID(now)
		res.SnapshotID = id
		snapPath = filepath.Join(opts.SnapDir, id)
		if err := os.MkdirAll(snapPath, 0o750); err != nil {
			return res, err
		}
		if existed {
			if err := os.WriteFile(filepath.Join(snapPath, "before.nft"), []byte(before), 0o600); err != nil {
				return res, err
			}
		}
		meta := SnapshotMeta{ID: id, Table: rs.Table, CreatedAt: now, Reason: opts.Reason, Existed: existed, Counts: res.Counts}
		mb, _ := json.MarshalIndent(meta, "", "  ")
		if err := os.WriteFile(filepath.Join(snapPath, "meta.json"), mb, 0o600); err != nil {
			return res, err
		}
	} else {
		res.SnapshotID = opts.SnapshotID
		if err := os.MkdirAll(snapPath, 0o750); err != nil {
			return res, err
		}
	}
	// 每次覆盖 new.nft / apply.nft：复用快照时反映最新累积策略。
	if err := os.WriteFile(filepath.Join(snapPath, "new.nft"), []byte(text), 0o600); err != nil {
		return res, err
	}
	runFile := filepath.Join(snapPath, "apply.nft")
	if err := os.WriteFile(runFile, []byte(text), 0o600); err != nil {
		return res, err
	}
	res.File = runFile
	if _, err := Exec("nft", "-f", runFile); err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "permitted") || strings.Contains(low, "permission") || strings.Contains(low, "not allowed") {
			return res, fmt.Errorf("应用失败：nft 需要 root/CAP_NET_ADMIN（当前权限不足）: %w", err)
		}
		return res, fmt.Errorf("应用失败（nft 事务已回退，旧规则未变）: %w", err)
	}
	// nft -f 是事务性的：成功即说明规则已落内核，表必然存在，无需再查一次。
	res.Applied = true
	return res, nil
}

// snapshotID 生成快照目录名。
//
// 只精确到秒会在“确认后立刻保存并应用下一版”时重名：第二次 apply 会覆盖
// 第一次的 before.nft / policy.before.json，导致回滚依据被改写、审计里也分不清两次变更。
// 追加随机后缀保证同一秒内的连续 apply 各有独立快照。
func snapshotID(now time.Time) string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return now.UTC().Format("20060102T150405.000000000Z")
	}
	return now.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:])
}

// SnapshotTable 读取快照记录的表名。
//
// 回滚必须以快照为准：配置里的 firewall.table 与策略文件里的 table 可能不一致，
// 按配置里的默认名删表会删错（或删不掉）表。
func SnapshotTable(snapDir, id string) (string, error) {
	b, err := os.ReadFile(filepath.Join(snapDir, id, "meta.json"))
	if err != nil {
		return "", err
	}
	var meta SnapshotMeta
	if err := json.Unmarshal(b, &meta); err != nil {
		return "", err
	}
	return meta.Table, nil
}

// Rollback 用快照恢复上一版。
func Rollback(snapDir, id, table string) error {
	dir := filepath.Join(snapDir, id)
	metaB, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return fmt.Errorf("找不到快照 %s: %w", id, err)
	}
	var meta SnapshotMeta
	if err := json.Unmarshal(metaB, &meta); err != nil {
		return err
	}
	if table == "" {
		table = meta.Table
	}
	before, err := os.ReadFile(filepath.Join(dir, "before.nft"))
	if err != nil && meta.Existed {
		return fmt.Errorf("快照缺少 before.nft: %w", err)
	}
	var text string
	if meta.Existed {
		text = fmt.Sprintf("delete table inet %s\n%s", table, string(before))
	} else {
		text = fmt.Sprintf("delete table inet %s\n", table)
	}
	runFile := filepath.Join(dir, "rollback.nft")
	if err := os.WriteFile(runFile, []byte(text), 0o600); err != nil {
		return err
	}
	if _, err := Exec("nft", "-f", runFile); err != nil {
		return fmt.Errorf("回滚失败: %w", err)
	}
	if meta.Existed && !TableExists(table) {
		return fmt.Errorf("回滚后校验失败：表 inet %s 未恢复", table)
	}
	return nil
}
