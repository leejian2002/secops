// Package suggest 把"容器对外暴露了什么"变成"人要不要放行/封禁"的待确认项。
//
// 设计原则（与 fail2ban 的"干跑必须命中"同源）：
//   - 扫描只产出建议，绝不自动改策略；
//   - 建议有稳定 ID，人接受后写入 overlay.json（不碰人的 fw.json）；
//   - 接受动作仍然走 apply + 60s 确认窗口，误点可以回滚。
package suggest

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"secops/internal/audit"
	"secops/internal/config"
	"secops/internal/docker"
	"secops/internal/policy"
)

// 建议类型。
const (
	KindPublicPort  = "public_port"  // 0.0.0.0 发布端口未纳入策略
	KindHostNetwork = "host_network" // --network host 容器
	KindNewIface    = "new_iface"    // 出现了未纳入规则集的网桥
	KindCNIIface    = "cni_iface"    // k8s/CNI 设备（默认不纳入）
	KindStaleIface  = "stale_iface"  // 策略里写了、主机上已不存在的 docker 网桥
)

// 动作类型。
const (
	ActionDenyPort  = "deny_port"
	ActionAllowPort = "allow_port"
	ActionAddIface  = "add_iface"
	ActionDropIface = "drop_iface"
	ActionManual    = "manual"
)

// 状态。
const (
	StatusOpen      = "open"
	StatusAccepted  = "accepted"
	StatusDismissed = "dismissed"
)

// Action 是"接受这条建议"会做什么。
type Action struct {
	Type  string `json:"type"`
	Port  int    `json:"port,omitempty"`
	Proto string `json:"proto,omitempty"`
	Iface string `json:"iface,omitempty"`
}

// Item 是一条待确认建议。
type Item struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	Severity   string    `json:"severity"` // high|medium|low
	Title      string    `json:"title"`
	Detail     string    `json:"detail"`
	Action     Action    `json:"action"`
	Container  string    `json:"container,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	Status     string    `json:"status"`
	SnapshotID string    `json:"snapshot_id,omitempty"`
}

// Store 是 suggestions.json 的内容。
type Store struct {
	Version     int       `json:"version"`
	GeneratedAt time.Time `json:"generated_at"`
	Items       []Item    `json:"items"`
}

// Path 返回建议文件路径。
func Path(stateDir string) string { return filepath.Join(stateDir, "suggestions.json") }

// ID 返回建议的稳定 ID（sha1(kind|key) 前 10 位），供 API/CLI 复用。
func ID(kind, key string) string {
	sum := sha1.Sum([]byte(kind + "|" + key))
	return hex.EncodeToString(sum[:])[:10]
}

func id(kind, key string) string {
	sum := sha1.Sum([]byte(kind + "|" + key))
	return hex.EncodeToString(sum[:])[:10]
}

// Scan 根据 docker 现状与策略生成建议（纯函数，便于单测）。
func Scan(spec policy.Spec, info docker.Info, now time.Time) []Item {
	var items []Item
	add := func(it Item) {
		it.Status = StatusOpen
		it.FirstSeen, it.LastSeen = now, now
		items = append(items, it)
	}

	covered := func(proto string, port int) bool {
		for _, d := range spec.DenyPorts {
			if d.Port == port && protoEq(d.Proto, proto) {
				return true
			}
		}
		for _, a := range spec.AllowPorts {
			if a.Port == port && protoEq(a.Proto, proto) {
				return true
			}
		}
		return false
	}

	// 1) 对外发布端口
	// 同一个宿主端口通常同时出现在 0.0.0.0 与 [::] 两条记录里，必须按 proto/port 去重，
	// 否则会生成两条 ID 相同的建议（接受第二条时报"已处理"）。
	seenPort := map[string]bool{}
	for _, p := range info.PublicPorts() {
		if !p.Public {
			continue
		}
		if covered(p.Proto, p.HostPort) {
			continue
		}
		key := fmt.Sprintf("%s/%d", p.Proto, p.HostPort)
		if seenPort[key] {
			continue
		}
		seenPort[key] = true
		// docker 段 + allow_only 已经把入向收紧，不再重复提示
		if spec.Docker.Enabled && spec.AllowOnly {
			continue
		}
		add(Item{
			ID:        id(KindPublicPort, fmt.Sprintf("%s/%d", p.Proto, p.HostPort)),
			Kind:      KindPublicPort,
			Severity:  "high",
			Title:     fmt.Sprintf("容器端口 %d/%s 对外暴露（%s → 容器 %d）", p.HostPort, p.Proto, p.Container, p.InnerPort),
			Detail:    "该端口由 Docker 的 DNAT 直接放行，宿主 input 链看不到。建议二选一：封禁（deny_ports）或只允许白名单来源（allow_ports）。",
			Container: p.Container,
			Action:    Action{Type: ActionDenyPort, Port: p.HostPort, Proto: p.Proto},
		})
	}

	// 2) host 模式容器
	for _, c := range info.HostNetwork {
		add(Item{
			ID:        id(KindHostNetwork, c),
			Kind:      KindHostNetwork,
			Severity:  "medium",
			Title:     "容器 " + c + " 使用 --network host",
			Detail:    "host 模式容器的端口监听在宿主上，走 input 链，docker 段（forward）对它无效。请用 ss -tlnp 核对监听端口后，为该端口设置 allow_ports 或 deny_ports。",
			Container: c,
			Action:    Action{Type: ActionManual},
		})
	}

	// 3) 未纳入规则集的 docker 网桥
	if spec.Docker.Enabled {
		have := map[string]bool{}
		for _, i := range spec.Docker.Ifaces {
			have[i] = true
		}
		for _, i := range info.Ifaces {
			if have[i] {
				continue
			}
			add(Item{
				ID:       id(KindNewIface, i),
				Kind:     KindNewIface,
				Severity: "high",
				Title:    "新网桥 " + i + " 未纳入 forward 规则",
				Detail:   "该网桥上的容器流量当前不受 secops 治理（链在、规则在、就是不命中）。接受后写入 overlay 并重新 apply。",
				Action:   Action{Type: ActionAddIface, Iface: i},
			})
		}
	}

	// 4) 失效网桥：策略里写了、主机上已经不存在（docker 网络被重建/删除）
	//    只认 docker 自有网桥（docker0 / br-*），避免把 eth1、bond0 这类人手写的设备误判为失效。
	if info.Reachable {
		live := map[string]bool{}
		for _, i := range info.Ifaces {
			live[i] = true
		}
		for _, i := range info.CNIIfaces {
			live[i] = true
		}
		for _, i := range spec.Docker.Ifaces {
			if live[i] || !IsDockerBridge(i) {
				continue
			}
			add(Item{
				ID:       id(KindStaleIface, i),
				Kind:     KindStaleIface,
				Severity: "low",
				Title:    "网桥 " + i + " 已不存在，但仍在规则里",
				Detail:   "docker 网络被删除或重建后，旧网桥名不会自己消失：规则还在，只是永不命中（不是漏洞，但会让人误判治理范围）。接受后从编译视图里移除该网桥，人的 fw.json 不动。",
				Action:   Action{Type: ActionDropIface, Iface: i},
			})
		}
	}

	// 5) CNI 设备：永远只提示，不自动纳管
	if len(info.CNIIfaces) > 0 {
		add(Item{
			ID:       id(KindCNIIface, strings.Join(info.CNIIfaces, ",")),
			Kind:     KindCNIIface,
			Severity: "medium",
			Title:    "检测到 k8s/CNI 网络设备：" + strings.Join(info.CNIIfaces, ", "),
			Detail:   "CNI 设备名随集群重建会漂移，自动纳入会造成频繁误封。确认需要治理时，请把设备名写进 docker.ifaces 并观察影子期。",
			Action:   Action{Type: ActionManual},
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].Severity != items[j].Severity {
			return severityRank(items[i].Severity) < severityRank(items[j].Severity)
		}
		if items[i].Kind != items[j].Kind {
			return items[i].Kind < items[j].Kind
		}
		return items[i].ID < items[j].ID
	})
	return items
}

// IsDockerBridge 判断是否是 docker 自己创建的网桥（docker0 或 br-<12位>）。
// 只对这类设备做"失效"判定，避免把人手写的 eth1/bond0/自定义网桥误判。
func IsDockerBridge(name string) bool {
	if name == "docker0" {
		return true
	}
	return strings.HasPrefix(name, "br-")
}

// IfaceView 是"策略 vs 实际"的网桥对照，供 Web/CLI 展示。
type IfaceView struct {
	Reachable    bool     `json:"reachable"`
	Enabled      bool     `json:"enabled"`
	PolicyIfaces []string `json:"policy_ifaces"`
	LiveIfaces   []string `json:"live_ifaces"`
	Stale        []string `json:"stale"`
	Missing      []string `json:"missing"`
	HostNetwork  []string `json:"host_network"`
	CNI          []string `json:"cni"`
}

// ViewIface 计算网桥对照（纯函数）。
func ViewIface(spec policy.Spec, info docker.Info) IfaceView {
	v := IfaceView{Reachable: info.Reachable, Enabled: spec.Docker.Enabled,
		PolicyIfaces: append([]string{}, spec.Docker.Ifaces...),
		LiveIfaces:   append([]string{}, info.Ifaces...),
		HostNetwork:  append([]string{}, info.HostNetwork...),
		CNI:          append([]string{}, info.CNIIfaces...)}
	live := map[string]bool{}
	for _, i := range info.Ifaces {
		live[i] = true
	}
	for _, i := range info.CNIIfaces {
		live[i] = true
	}
	have := map[string]bool{}
	for _, i := range spec.Docker.Ifaces {
		have[i] = true
		if !live[i] && IsDockerBridge(i) && info.Reachable {
			v.Stale = append(v.Stale, i)
		}
	}
	for _, i := range info.Ifaces {
		// 未纳入 = 主机上存在、策略里没写；与 docker 段是否开启无关，
		// Web 面板要能一眼看出"这些网桥现在完全不受管"。
		if !have[i] {
			v.Missing = append(v.Missing, i)
		}
	}
	return v
}

// PruneStale 返回仍然"确实不存在"的失效网桥（接受前必须复核，避免把活网桥删掉）。
func PruneStale(spec policy.Spec, info docker.Info) []string { return ViewIface(spec, info).Stale }

func protoEq(a, b string) bool {
	norm := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			return "tcp"
		}
		return s
	}
	return norm(a) == norm(b)
}

func severityRank(s string) int {
	switch s {
	case "high":
		return 0
	case "medium":
		return 1
	}
	return 2
}

// Merge 把新扫描结果与旧状态合并：已接受/已忽略的保留，新出现的为 open，消失的 open 项自动清除。
func Merge(old Store, fresh []Item, now time.Time) Store {
	prev := map[string]Item{}
	for _, it := range old.Items {
		prev[it.ID] = it
	}
	out := Store{Version: 1, GeneratedAt: now}
	for _, it := range fresh {
		if p, ok := prev[it.ID]; ok {
			it.FirstSeen = p.FirstSeen
			if p.Status == StatusAccepted || p.Status == StatusDismissed {
				it.Status = p.Status
				it.SnapshotID = p.SnapshotID
			}
		}
		out.Items = append(out.Items, it)
	}
	// 保留最近 30 天内的历史决定（不重新提示，但可追溯）
	cut := now.Add(-30 * 24 * time.Hour)
	for _, p := range old.Items {
		if p.Status == StatusOpen {
			continue
		}
		if p.LastSeen.Before(cut) {
			continue
		}
		found := false
		for _, it := range out.Items {
			if it.ID == p.ID {
				found = true
				break
			}
		}
		if !found {
			out.Items = append(out.Items, p)
		}
	}
	sort.Slice(out.Items, func(i, j int) bool {
		if out.Items[i].Status != out.Items[j].Status {
			return out.Items[i].Status < out.Items[j].Status // open 在前
		}
		return severityRank(out.Items[i].Severity) < severityRank(out.Items[j].Severity)
	})
	return out
}

// LoadStore 读建议文件；不存在时返回空 Store。
func LoadStore(path string) (Store, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Store{Version: 1}, nil
		}
		return Store{}, err
	}
	var s Store
	if len(b) == 0 {
		return Store{Version: 1}, nil
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("suggestions.json 解析失败: %w", err)
	}
	return s, nil
}

// SaveStore 原子写建议文件。
func SaveStore(path string, s Store) error {
	s.Version = 1
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ScanAndSave 是一次完整扫描：读策略、探测 docker、合并、落盘，返回新的 Store。
func ScanAndSave(cfg *config.Config, paths config.Paths, spec policy.Spec) (Store, error) {
	info := docker.Detect()
	now := time.Now().UTC()
	p := Path(paths.StateDir)
	old, err := LoadStore(p)
	if err != nil {
		return old, err
	}
	st := Merge(old, Scan(spec, info, now), now)
	return st, SaveStore(p, st)
}

// ErrManual 表示这类建议必须人工处理，不能一键接受。
var ErrManual = fmt.Errorf("该建议需要人工处理（涉及 host 网络/CNI 命名，自动改写会误伤）")

// Apply 建议接受：把动作写进 overlay（不直接改人的策略文件）。
//
// cidrs 只在 allow_port 动作下使用；为空时回退全局 allow（由 policy.Compile 处理）。
func Accept(ov policy.Overlay, it Item, cidrs []string) (policy.Overlay, error) {
	switch it.Action.Type {
	case ActionDenyPort:
		for _, d := range ov.DenyPorts {
			if d.Port == it.Action.Port && protoEq(d.Proto, it.Action.Proto) {
				return ov, fmt.Errorf("端口 %d/%s 已在增量里", d.Port, d.Proto)
			}
		}
		ov.DenyPorts = append(ov.DenyPorts, policy.PortDenySpec{
			Port: it.Action.Port, Proto: it.Action.Proto, Note: "接受建议 " + it.ID,
		})
	case ActionAllowPort:
		ov.AllowPorts = append(ov.AllowPorts, policy.PortAllowSpec{
			Port: it.Action.Port, Proto: it.Action.Proto, CIDRs: cidrs, Note: "接受建议 " + it.ID,
		})
	case ActionAddIface:
		for _, i := range ov.ExtraIfaces {
			if i == it.Action.Iface {
				return ov, fmt.Errorf("网桥 %s 已在增量里", i)
			}
		}
		ov.ExtraIfaces = append(ov.ExtraIfaces, it.Action.Iface)
		ov.EnableDocker = true
	case ActionDropIface:
		if it.Action.Iface == "" {
			return ov, fmt.Errorf("建议缺少网桥名")
		}
		for _, i := range ov.DropIfaces {
			if i == it.Action.Iface {
				return ov, fmt.Errorf("网桥 %s 已在移除列表里", i)
			}
		}
		ov.DropIfaces = append(ov.DropIfaces, it.Action.Iface)
	case ActionManual:
		return ov, ErrManual
	default:
		return ov, fmt.Errorf("未知动作类型 %q", it.Action.Type)
	}
	ov.Origins = append(ov.Origins, it.ID+"@"+time.Now().UTC().Format(time.RFC3339))
	return ov, nil
}

// MarkDecision 在 Store 里记录接受/忽略结果。
func MarkDecision(s Store, id, status, snapshotID string) (Store, error) {
	for i := range s.Items {
		if s.Items[i].ID != id {
			continue
		}
		s.Items[i].Status = status
		if snapshotID != "" {
			s.Items[i].SnapshotID = snapshotID
		}
		s.Items[i].LastSeen = time.Now().UTC()
		return s, nil
	}
	return s, fmt.Errorf("建议 %q 不存在（可能已被处理）", id)
}

// Find 按 ID 取建议。
func Find(s Store, id string) (Item, bool) {
	for _, it := range s.Items {
		if it.ID == id {
			return it, true
		}
	}
	return Item{}, false
}

// OpenCount 统计待确认条数（管理台角标用）。
func OpenCount(s Store) int {
	n := 0
	for _, it := range s.Items {
		if it.Status == StatusOpen {
			n++
		}
	}
	return n
}

// AcceptAndApply 是"接受建议"的完整事务：写 overlay → 编译 → apply（进入待确认窗口）。
//
// 失败回滚顺序刻意如此：overlay 先落盘，因为 apply 的 merged spec 来自内存；
// 若 apply 失败，overlay 按原始字节还原，做到"没生效就不留痕"。
func AcceptAndApply(cfg *config.Config, paths config.Paths, lg *audit.Log, id string, cidrs []string, actor string) (policy.ApplyResult, policy.Overlay, error) {
	var res policy.ApplyResult
	var ov policy.Overlay

	sp := filepath.Join(paths.PolicyDir, "fw.json")
	op := policy.OverlayPath(paths.PolicyDir)

	base, err := policy.Load(sp)
	if err != nil {
		return res, ov, fmt.Errorf("读取策略失败: %w", err)
	}
	ov, err = policy.LoadOverlay(op)
	if err != nil {
		return res, ov, err
	}
	store, err := LoadStore(Path(paths.StateDir))
	if err != nil {
		return res, ov, err
	}
	it, ok := Find(store, id)
	if !ok {
		return res, ov, fmt.Errorf("建议 %q 不存在", id)
	}
	if it.Status != StatusOpen {
		return res, ov, fmt.Errorf("建议已处理（%s）", it.Status)
	}

	newOv, err := Accept(ov, it, cidrs)
	if err != nil {
		return res, ov, err
	}
	merged := policy.ApplyOverlay(base, newOv)
	idx, err := policy.LoadGeoIndex(paths.StatePath)
	if err != nil {
		return res, ov, fmt.Errorf("读取地理集合失败: %w", err)
	}
	c, err := policy.CompileWithGeo(merged, cfg.Firewall.Table, idx)
	if err != nil {
		return res, ov, fmt.Errorf("编译失败: %w", err)
	}

	// 移除失效网桥前必须复核：此刻它若又回来了（docker 网络在别处被重建），就拒绝，
	// 否则会把人正在用的网桥从编译视图里抹掉。
	if it.Action.Type == ActionDropIface {
		if err := CanDrop(detectInfo(), it.Action.Iface); err != nil {
			return res, ov, err
		}
	}

	prev, _ := os.ReadFile(op)
	newOv.UpdatedAt = time.Now().UTC() // 让返回体与落盘内容一致（SaveOverlay 内部还会再盖一次时间戳）
	if err := policy.SaveOverlay(op, newOv); err != nil {
		return res, ov, err
	}
	res, err = policy.Apply(cfg, paths, c, actor, "suggestion:"+it.ID, false, lg)
	if err != nil {
		if len(prev) > 0 {
			_ = os.WriteFile(op, prev, 0o600)
		} else {
			_ = os.Remove(op)
		}
		return res, ov, fmt.Errorf("应用失败（overlay 已回退，内核未变）: %w", err)
	}
	if res.Pending != nil {
		store, _ = MarkDecision(store, it.ID, StatusAccepted, res.Pending.SnapshotID)
		_ = SaveStore(Path(paths.StateDir), store)
	}
	return res, newOv, nil
}

// UnblockAndApply 解封一条已接受的封禁端口建议：从 overlay 移除该建议产生的 deny_port 条目，
// 重新编译应用（进入确认窗口），并把建议状态改回 open（重新待确认）。
//
// 只移除 overlay 中由该建议写入的条目（Note 匹配），人的 fw.json 永不被改写；
// 若该端口同时被 fw.json 封禁，解封后仍会封禁，需人自行处理 fw.json。
func UnblockAndApply(cfg *config.Config, paths config.Paths, lg *audit.Log, id, actor string) (policy.ApplyResult, policy.Overlay, error) {
    var res policy.ApplyResult
    var ov policy.Overlay

    store, err := LoadStore(Path(paths.StateDir))
    if err != nil {
        return res, ov, err
    }
    it, ok := Find(store, id)
    if !ok {
        return res, ov, fmt.Errorf("建议 %q 不存在", id)
    }
    if it.Status != StatusAccepted {
        return res, ov, fmt.Errorf("建议未处于已封禁状态（当前 %s），无法解封", it.Status)
    }
    if it.Action.Type != ActionDenyPort {
        return res, ov, fmt.Errorf("该建议动作是 %s，不是封禁端口，无需解封", it.Action.Type)
    }

    note := "接受建议 " + it.ID
    res, ov, err = ApplyOverlayChange(cfg, paths, lg, actor, "suggestion:unblock "+id,
        func(next *policy.Overlay) error {
            kept := make([]policy.PortDenySpec, 0, len(next.DenyPorts))
            for _, d := range next.DenyPorts {
                if d.Note == note {
                    continue
                }
                kept = append(kept, d)
            }
            next.DenyPorts = kept
            return nil
        })
    if err != nil {
        return res, ov, err
    }
    // 解封后改回 open：端口若仍暴露，下次扫描会再次提示，由人重新决定
    if store, err = MarkDecision(store, id, StatusOpen, ""); err != nil {
        return res, ov, err
    }
    _ = SaveStore(Path(paths.StateDir), store)
    return res, ov, nil
}

// CanDrop 判断某个网桥是否真的可以判定为"已失效"（导出以便 CLI/API 在 dry-run 前也能校验）。
// docker 不可达时一律拒绝（宁可留一条不命中的规则，也不要错误删掉活网桥）。
func CanDrop(info docker.Info, iface string) error {
	if !info.Reachable {
		return fmt.Errorf("docker 不可达，无法复核网桥 %s 是否真的已失效，拒绝执行", iface)
	}
	for _, i := range info.Ifaces {
		if i == iface {
			return fmt.Errorf("网桥 %s 仍然存在，拒绝移除（可能刚被重建）", i)
		}
	}
	return nil
}

// ApplyOverlayChange 是通用的"改 overlay → 编译 → apply（进入确认窗口）"事务。
// mutate 只允许动 overlay 的加/减字段；人的 fw.json 永远不被改写。
func ApplyOverlayChange(cfg *config.Config, paths config.Paths, lg *audit.Log, actor, reason string,
	mutate func(*policy.Overlay) error) (policy.ApplyResult, policy.Overlay, error) {
	var res policy.ApplyResult
	var ov policy.Overlay
	sp := filepath.Join(paths.PolicyDir, "fw.json")
	op := policy.OverlayPath(paths.PolicyDir)

	base, err := policy.Load(sp)
	if err != nil {
		return res, ov, fmt.Errorf("读取策略失败: %w", err)
	}
	ov, err = policy.LoadOverlay(op)
	if err != nil {
		return res, ov, err
	}
	next := ov
	next.DenyPorts = append([]policy.PortDenySpec{}, ov.DenyPorts...)
	next.AllowPorts = append([]policy.PortAllowSpec{}, ov.AllowPorts...)
	next.ExtraIfaces = append([]string{}, ov.ExtraIfaces...)
	next.DropIfaces = append([]string{}, ov.DropIfaces...)
	next.Origins = append([]string{}, ov.Origins...)
	if err := mutate(&next); err != nil {
		return res, ov, err
	}
	merged := policy.ApplyOverlay(base, next)
	idx, err := policy.LoadGeoIndex(paths.StatePath)
	if err != nil {
		return res, ov, fmt.Errorf("读取地理集合失败: %w", err)
	}
	c, err := policy.CompileWithGeo(merged, cfg.Firewall.Table, idx)
	if err != nil {
		return res, ov, fmt.Errorf("编译失败: %w", err)
	}
	prev, _ := os.ReadFile(op)
	next.UpdatedAt = time.Now().UTC()
	if err := policy.SaveOverlay(op, next); err != nil {
		return res, ov, err
	}
	res, err = policy.Apply(cfg, paths, c, actor, reason, false, lg)
	if err != nil {
		if len(prev) > 0 {
			_ = os.WriteFile(op, prev, 0o600)
		} else {
			_ = os.Remove(op)
		}
		return res, ov, fmt.Errorf("应用失败（overlay 已回退，内核未变）: %w", err)
	}
	return res, next, nil
}

// PruneIfaces 从编译视图里移除一批"已失效"的 docker 网桥（调用方必须先用 PruneStale 复核）。
func PruneIfaces(cfg *config.Config, paths config.Paths, lg *audit.Log, ifaces []string, actor string) (policy.ApplyResult, policy.Overlay, error) {
	info := detectInfo()
	for _, i := range ifaces {
		if err := CanDrop(info, i); err != nil {
			return policy.ApplyResult{}, policy.Overlay{}, err
		}
	}
	return ApplyOverlayChange(cfg, paths, lg, actor, "docker:prune "+strings.Join(ifaces, ","),
		func(next *policy.Overlay) error {
			for _, i := range ifaces {
				next.DropIfaces = appendStr(next.DropIfaces, i)
				next.ExtraIfaces = dropStr(next.ExtraIfaces, i)
			}
			next.Origins = append(next.Origins, "prune@"+time.Now().UTC().Format(time.RFC3339))
			return nil
		})
}

// AttachIfaces 把一批新网桥纳入 forward 治理（写 overlay extra_ifaces 并打开 docker 段）。
func AttachIfaces(cfg *config.Config, paths config.Paths, lg *audit.Log, ifaces []string, actor string) (policy.ApplyResult, policy.Overlay, error) {
	return ApplyOverlayChange(cfg, paths, lg, actor, "docker:attach "+strings.Join(ifaces, ","),
		func(next *policy.Overlay) error {
			for _, i := range ifaces {
				next.ExtraIfaces = appendStr(next.ExtraIfaces, i)
				next.DropIfaces = dropStr(next.DropIfaces, i)
			}
			next.EnableDocker = true
			next.Origins = append(next.Origins, "attach@"+time.Now().UTC().Format(time.RFC3339))
			return nil
		})
}

func appendStr(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func dropStr(list []string, v string) []string {
	out := list[:0]
	for _, x := range list {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

// detectInfo 可被测试替换（AcceptAndApply 里"失效网桥必须复核"依赖它）。
var detectInfo = docker.Detect

// Watch 周期扫描容器暴露面并更新建议文件。只写建议，永不改规则。
func Watch(cfg *config.Config, paths config.Paths, interval time.Duration, stop <-chan struct{}) {
	if interval <= 0 {
		return
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			spec, err := policy.LoadMerged(filepath.Join(paths.PolicyDir, "fw.json"), policy.OverlayPath(paths.PolicyDir))
			if err != nil {
				continue
			}
			store, err := ScanAndSave(cfg, paths, spec)
			if err != nil || !cfg.Suggest.AutoAddIfaces {
				continue
			}
			// 自动纳管新网桥：只处理 new_iface，且仍然走 overlay + 60s 确认窗口。
			// 有未确认变更时 policy.Apply 会拒绝，这时保持建议 open，等窗口走完下一轮再试。
			for _, it := range store.Items {
				if it.Status != StatusOpen || it.Kind != KindNewIface {
					continue
				}
				if _, _, err := AcceptAndApply(cfg, paths, nil, it.ID, nil, "daemon:auto"); err != nil {
					break
				}
			}
		}
	}
}
