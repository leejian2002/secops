// peers.go：管理入口候选 IP 的只读面板。
//
// 与 `secops peers` 完全同源（internal/hostinfo），只多一步：把"是否已在策略 allow 里"
// 标出来，避免用户在 Web 上重复加白。这里不写任何策略——是否放行某来源是人的安全决策。

package api

import (
	"net/http"
	"net/netip"
	"os"
	"strings"

	"secops/internal/hostinfo"
	"secops/internal/policy"
)

type peerRow struct {
	hostinfo.Peer
	InAllow bool `json:"in_allow"`
}

type peersView struct {
	Vendor      string    `json:"vendor"`
	ConsoleHint string    `json:"console_hint"`
	Peers       []peerRow `json:"peers"`
	RescueIPs   []string  `json:"rescue_ips,omitempty"`
	Allow       []string  `json:"allow,omitempty"`
	Warnings    []string  `json:"warnings,omitempty"`
	PolicyError string    `json:"policy_error,omitempty"`
}

func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	peers := hostinfo.SSHPeers()
	v := hostinfo.Vendor("")
	sug := hostinfo.BuildSuggestions(s.Cfg.Guard.RescueIPs, v, peers)
	view := peersView{
		Vendor: sug.Vendor, ConsoleHint: sug.ConsoleHint,
		RescueIPs: sug.RescueIPs, Warnings: sug.Warnings,
	}

	allow := []string{}
	pp := policy.BasePolicyPath(s.Paths.PolicyDir)
	if _, err := os.Stat(pp); err == nil {
		spec, err := policy.LoadMerged(pp, policy.OverlayPath(s.Paths.PolicyDir))
		if err != nil {
			view.PolicyError = err.Error()
		} else {
			allow = append(allow, spec.Allow...)
		}
	}
	view.Allow = allow
	for _, p := range peers {
		view.Peers = append(view.Peers, peerRow{Peer: p, InAllow: addrInAllow(p.IP, allow)})
	}
	writeJSON(w, http.StatusOK, view)
}

func addrInAllow(ip string, allow []string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, rule := range allow {
		rule = strings.TrimSpace(rule)
		if rule == "" {
			continue
		}
		if p, err := netip.ParsePrefix(rule); err == nil && p.Contains(a) {
			return true
		}
		if b, err := netip.ParseAddr(rule); err == nil && b == a {
			return true
		}
	}
	return false
}
