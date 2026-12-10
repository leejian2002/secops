// Package reconcile 负责"重启/外部改动之后，规则还在不在"。
//
// 三个真实故障场景：
//  1. 服务器 reboot：nftables 规则不持久化，内核里一条都没了 —— 必须恢复，否则等于裸奔；
//  2. 确认窗口内重启：pending.json 的倒计时停在半路，没有人回滚，之后的 apply 会被一直拒绝；
//  3. docker 重启 / 网络重建：容器网桥名可能从 br-1a2b 变成 br-9f8e，forward 链匹配不到新网桥，
//     保护静默失效（"链在、规则在、就是不命中"）。
//
// 本包只做"增量恢复与告警"，绝不擅自改动用户策略：网桥漂移只报告，不自动改规则。
package reconcile

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/docker"
	"secops/internal/fw"
	"secops/internal/policy"
	"secops/internal/rollback"
)

// Status 是一次检查的结论（可直接 JSON 给 CLI / API）。
type Status struct {
	Table            string   `json:"table"`
	TablePresent     bool     `json:"table_present"`
	ActiveRuleset    bool     `json:"active_ruleset_available"`
	ActiveAppliedAt  string   `json:"active_applied_at,omitempty"`
	ActiveSource     string   `json:"active_source,omitempty"`
	Pending          bool     `json:"pending"`
	PendingOverdue   bool     `json:"pending_overdue"`
	DockerEnabled    bool     `json:"docker_enabled"`
	DockerIfacesRule []string `json:"docker_ifaces_in_ruleset,omitempty"`
	DockerIfacesNow  []string `json:"docker_ifaces_now,omitempty"`
	DockerDrift      []string `json:"docker_drift,omitempty"`
	RescueEmpty      bool     `json:"rescue_empty"`
	Notes            []string `json:"notes,omitempty"`
}

// Check 只读检查，不做任何变更（不需要 root 也能跑文件部分）。
func Check(cfg *config.Config, paths config.Paths) Status {
	table := cfg.Firewall.Table
	st := Status{Table: table, TablePresent: fw.TableExists(table)}
	if _, meta, ok := fw.LoadActive(paths.StateDir); ok {
		st.ActiveRuleset = true
		if meta != nil {
			st.ActiveAppliedAt = meta.AppliedAt.Format(time.RFC3339)
			st.ActiveSource = meta.Source
			st.DockerIfacesRule = meta.DockerIfaces
			st.DockerEnabled = len(meta.DockerIfaces) > 0
		}
	}
	if p, ok, _ := rollback.ReadPending(paths.PendingPath); ok {
		st.Pending = true
		st.PendingOverdue = time.Now().After(p.Deadline)
	}
	st.DockerIfacesNow = docker.DiscoverIfaces("/sys/class/net")
	if st.DockerEnabled {
		st.DockerDrift = diffIfaces(st.DockerIfacesRule, st.DockerIfacesNow)
	}
	st.RescueEmpty = len(cfg.Guard.RescueIPs) == 0

	if !st.TablePresent {
		if st.ActiveRuleset {
			st.Notes = append(st.Notes, "表不存在但有落盘规则：reboot 或外部 flush，可恢复（secops fw reconcile）")
		} else {
			st.Notes = append(st.Notes, "表不存在且无落盘规则：当前无任何入站防护")
		}
	}
	if st.PendingOverdue {
		st.Notes = append(st.Notes, "存在超期未确认的变更：需回滚，否则后续 apply 会被持续拒绝")
	}
	if len(st.DockerDrift) > 0 {
		st.Notes = append(st.Notes, "容器网桥与规则里的列表不一致：forward 链对网桥 "+strings.Join(st.DockerDrift, ",")+" 不生效")
	}
	if st.RescueEmpty {
		st.Notes = append(st.Notes, "guard.rescue_ips 为空：一旦 allow_only 误封运维 IP，只有云控制台能救")
	}
	return st
}

// Report 是一次 Boot 的动作结果。
type Report struct {
	Restored   bool     `json:"restored"`
	RolledBack bool     `json:"rolled_back"`
	Synced     bool     `json:"synced"`
	Drift      []string `json:"drift,omitempty"`
	Notes      []string `json:"notes,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// Boot 在守护进程启动时调用：先处理超期 pending，再恢复缺失的表，最后刷新落盘与漂移报告。
//
// 顺序刻意如此：若上次 apply 后没确认就重启，先回滚到旧规则，再恢复旧规则，避免把"未验证的新规则"当默认。
func Boot(cfg *config.Config, paths config.Paths, lg *audit.Log) Report {
	var rep Report
	table := cfg.Firewall.Table

	if p, ok, _ := rollback.ReadPending(paths.PendingPath); ok && time.Now().After(p.Deadline) {
		if err := policy.Rollback(paths, p.SnapshotID, p.Table, "secopsd", "重启后发现超过确认窗口，自动回滚", lg); err != nil {
			rep.Error = "回滚超期变更失败（pending 未清除，请人工处理）: " + err.Error()
			rep.Notes = append(rep.Notes, rep.Error)
		} else {
			rep.RolledBack = true
		}
	}
	if p, ok, _ := rollback.ReadPending(paths.PendingPath); ok && !time.Now().After(p.Deadline) {
		// 窗口内重启：有人正在做变更，别动内核
		rep.Notes = append(rep.Notes, fmt.Sprintf(
			"存在进行中的变更（截止 %s），等待确认或由 guard-watch 处理", p.Deadline.Format(time.RFC3339)))
		return rep
	}

	// 必须在处理完超期 pending 之后再读落盘规则：回滚会重写/清空 active.nft，
	// 提前读取会把刚被回滚掉的“未确认新规则”当成恢复源。
	// 同时继承上一份元数据里规则文本看不出来的指纹（docker_ifaces/allow_only/计数），
	// 否则每次 Boot/Watch 落盘都会清空它们，重启后 docker 漂移检测静默失效。
	text, prevMeta, recoverable := fw.LoadActive(paths.StateDir)

	if fw.TableExists(table) {
		sid, ifaces, allowOnly, counts := carryMeta(prevMeta)
		if _, err := fw.SaveActive(paths.StateDir, table, "sync", sid, ifaces, allowOnly, counts); err != nil {
			rep.Notes = append(rep.Notes, "刷新 active.nft 失败: "+err.Error())
		} else {
			rep.Synced = true
		}
	} else {
		if !recoverable {
			rep.Notes = append(rep.Notes, "无落盘规则可恢复（可能从未 apply 过）")
			return rep
		}
		if err := fw.RestoreActive(paths.StateDir, table, text); err != nil {
			rep.Error = err.Error()
			rep.Notes = append(rep.Notes, "恢复失败: "+err.Error())
			alog(lg, "reconcile.restore", table, "error", err.Error())
			return rep
		}
		rep.Restored = true
		alog(lg, "reconcile.restore", table, "ok", "reboot/external flush 后恢复规则")
		// 恢复后补一次 dump，保证 active.nft 与内核完全一致
		sid, ifaces, allowOnly, counts := carryMeta(prevMeta)
		_, _ = fw.SaveActive(paths.StateDir, table, "boot", sid, ifaces, allowOnly, counts)
	}

	st := Check(cfg, paths)
	rep.Drift = st.DockerDrift
	rep.Notes = append(rep.Notes, st.Notes...)
	return rep
}

// Watch 周期性巡检：表被外部清掉就恢复，网桥漂移就告警。
//
// 只做"恢复与告警"，不做策略决策：任何改变集合内容的动作仍然走 apply + 确认窗口。
// interval 来自 guard.reconcile_seconds，0 表示不巡检。
func Watch(cfg *config.Config, paths config.Paths, lg *audit.Log, interval time.Duration, stop <-chan struct{}) {
	if interval <= 0 {
		return
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	lastDrift := ""
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
		}

		if !fw.TableExists(cfg.Firewall.Table) {
			// 表没了：可能是人为 flush / 容器工具链重置 / 内核模块重载
			if p, ok, _ := rollback.ReadPending(paths.PendingPath); ok && time.Now().Before(p.Deadline) {
				continue // 变更进行中，交给 apply 流程
			}
			text, meta, ok := fw.LoadActive(paths.StateDir)
			if !ok {
				alog(lg, "reconcile.watch", cfg.Firewall.Table, "error", "表缺失且无落盘规则，无法恢复")
				continue
			}
			if err := fw.RestoreActive(paths.StateDir, cfg.Firewall.Table, text); err != nil {
				alog(lg, "reconcile.watch", cfg.Firewall.Table, "error", "巡检恢复失败: "+err.Error())
				continue
			}
			alog(lg, "reconcile.watch", cfg.Firewall.Table, "ok", "检测到表缺失，已按 active.nft 恢复")
			sid, ifaces, allowOnly, counts := carryMeta(meta)
			_, _ = fw.SaveActive(paths.StateDir, cfg.Firewall.Table, "boot", sid, ifaces, allowOnly, counts)
		}

		// 漂移检查：只在变化时写一次审计，避免刷日志
		if _, meta, ok := fw.LoadActive(paths.StateDir); ok && meta != nil && len(meta.DockerIfaces) > 0 {
			drift := diffIfaces(meta.DockerIfaces, docker.DiscoverIfaces("/sys/class/net"))
			if len(drift) > 0 {
				key := strings.Join(sorted(meta.DockerIfaces), ",") + "|" + strings.Join(drift, ",")
				if key != lastDrift {
					lastDrift = key
					alog(lg, "reconcile.drift", cfg.Firewall.Table, "warn",
						"容器网桥与规则不一致，受影响的网桥: "+strings.Join(drift, ",")+"（forward 链对其不生效）")
				}
			}
		}
	}
}

// carryMeta 返回重写 active.json 时需要继承的元数据字段。
//
// 规则文本（active.nft）里看不到"这些网桥属于 docker 治理"或"当初是 allow_only"，
// 只能从上一份 active.json 继承；否则重启/巡检恢复后 docker 漂移检测会静默失效。
func carryMeta(m *fw.ActiveMeta) (snapshotID string, ifaces []string, allowOnly bool, counts map[string]int) {
	if m == nil {
		return "", nil, false, nil
	}
	return m.SnapshotID, m.DockerIfaces, m.AllowOnly, m.Counts
}

func sorted(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// diffIfaces 返回"在规则里但当前不存在"以及"当前存在但不在规则里"的网桥名。
func diffIfaces(inRule, now []string) []string {
	rs := map[string]bool{}
	for _, i := range inRule {
		rs[i] = true
	}
	ns := map[string]bool{}
	for _, i := range now {
		ns[i] = true
	}
	var out []string
	for _, i := range sorted(inRule) {
		if !ns[i] {
			out = append(out, "-"+i)
		}
	}
	for _, i := range sorted(now) {
		if !rs[i] {
			out = append(out, "+"+i)
		}
	}
	return out
}

func alog(lg *audit.Log, action, target, result, detail string) {
	if lg == nil {
		return
	}
	_, _ = lg.Append(audit.Entry{Actor: "secopsd", Action: action, Target: target, Result: result,
		Detail: map[string]any{"msg": detail}})
}
