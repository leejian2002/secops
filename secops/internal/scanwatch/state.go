// state.go：把 Watcher 的滑窗状态落成可持久化的快照。
//
// 为什么需要它：扫描器常常"打一阵、歇一阵"，daemon 重启（升级/手动 restart）
// 如果只把窗口放在内存里，重启后前 5 分钟的计数全丢，本来能命中的 IP 也就漏了。
// 快照只保留窗口内样本 + 静默期时间戳，因此文件大小与在册 IP 数成正比、与历史无关。
package scanwatch

import (
	"sort"
	"time"
)

const stateVersion = 1

// Sample 是一次已观测请求的最小记录（时间 + 状态码）。
type Sample struct {
	T time.Time `json:"t"`
	S int       `json:"s"`
}

// IPState 是单个 IP 的快照。
type IPState struct {
	IP          string    `json:"ip"`
	Samples     []Sample  `json:"samples"`
	IntervalsMS []int64   `json:"intervals_ms,omitempty"`
	Last        time.Time `json:"last"`
	UA          string    `json:"ua,omitempty"`
}

// State 是 Watcher 的完整快照。
type State struct {
	Version   int                  `json:"version"`
	SavedAt   time.Time            `json:"saved_at"`
	IPs       []IPState            `json:"ips"`
	Cooldowns map[string]time.Time `json:"cooldowns,omitempty"`
}

// Snapshot 生成当前状态的快照：丢弃窗口外样本与已过期的静默期记录。
func (w *Watcher) Snapshot(now time.Time) State {
	w.mu.Lock()
	defer w.mu.Unlock()

	cut := now.Add(-w.cfg.Window)
	st := State{Version: stateVersion, SavedAt: now.UTC(), Cooldowns: map[string]time.Time{}}
	for ip, s := range w.perIP {
		if len(s.entries) == 0 {
			continue
		}
		samples := make([]Sample, 0, len(s.entries))
		for _, e := range s.entries {
			if e.ts.Before(cut) {
				continue
			}
			samples = append(samples, Sample{T: e.ts, S: e.status})
		}
		if len(samples) == 0 {
			continue
		}
		ips := IPState{IP: ip, Samples: samples, Last: s.last, UA: s.ua}
		for _, d := range s.intervals {
			ips.IntervalsMS = append(ips.IntervalsMS, d.Milliseconds())
		}
		st.IPs = append(st.IPs, ips)
	}
	for k, t := range w.last {
		if now.Sub(t) < w.cfg.Cooldown {
			st.Cooldowns[k] = t
		}
	}
	// 稳定排序：文件内容可复现，便于人肉 diff 与单测。
	sort.Slice(st.IPs, func(i, j int) bool { return st.IPs[i].IP < st.IPs[j].IP })
	if len(st.Cooldowns) == 0 {
		st.Cooldowns = nil
	}
	return st
}

// Restore 用快照恢复状态；窗口外的样本与过期静默期会被丢弃。
//
// 日志时间可能比本机时钟略快（NTP 偏差/多机时钟），因此只裁掉"太旧"的样本，
// 不因为时间在未来就丢弃——否则重启瞬间的几条新样本会被误删。
func (w *Watcher) Restore(st State, now time.Time) {
	if st.Version != 0 && st.Version > stateVersion {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	cut := now.Add(-w.cfg.Window)
	w.perIP = map[string]*ipState{}
	w.last = map[string]time.Time{}
	for _, ips := range st.IPs {
		if ips.IP == "" || len(ips.Samples) == 0 {
			continue
		}
		samples := append([]Sample(nil), ips.Samples...)
		sort.Slice(samples, func(i, j int) bool { return samples[i].T.Before(samples[j].T) })
		s := &ipState{ua: ips.UA}
		for _, sm := range samples {
			if sm.T.Before(cut) {
				continue
			}
			s.entries = append(s.entries, entry{ts: sm.T, status: sm.S})
			if sm.T.After(s.last) {
				s.last = sm.T
			}
		}
		if len(s.entries) == 0 {
			continue
		}
		for _, ms := range ips.IntervalsMS {
			s.intervals = append(s.intervals, time.Duration(ms)*time.Millisecond)
		}
		if len(s.intervals) > 64 {
			s.intervals = s.intervals[len(s.intervals)-64:]
		}
		w.perIP[ips.IP] = s
	}
	for k, t := range st.Cooldowns {
		if now.Sub(t) < w.cfg.Cooldown {
			w.last[k] = t
		}
	}
}

// TrackedIPs 返回当前状态表里的 IP 数量（给状态页显示用）。
func (w *Watcher) TrackedIPs() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.perIP)
}
