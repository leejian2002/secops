// iplookup.go：单个 IP 的规则归属查询。
//
// 一次查询给出四类信息，供前端决定下一步操作：
//  1. 是否命中白名单（allow_entries / allow），命中哪些条目与前缀；
//  2. 是否命中禁止集合（deny_entries / manual_deny），命中哪些条目与前缀；
//  3. 是否被 fail2ban 封禁，封在哪些 jail；
//  4. matched：是否落入任意 IP 规则（白或禁），决定前端该显示"删除"还是"加白/加禁"。
//
// 查询是只读的：不触碰内核、不写策略文件。策略口径与管理台完全一致
// （复用 buildPolicyView 的合并视图，旧 allow/manual_deny 已折算成条目）。

package api

import (
	"net/http"
	"strings"

	"secops/internal/f2b"
	"secops/internal/policy"
)

// ipLookupView 是 IP 归属查询的响应体。
type ipLookupView struct {
	IP          string               `json:"ip"`
	Matched     bool                 `json:"matched"`
	InAllow     []policy.IPMatchHit  `json:"in_allow,omitempty"`
	InDeny      []policy.IPMatchHit  `json:"in_deny,omitempty"`
	Banned      bool                 `json:"banned"`
	BannedJails []string             `json:"banned_jails,omitempty"`
	F2BError    string               `json:"f2b_error,omitempty"`
}

// handleIPLookup 处理 GET /api/v1/ip/lookup?ip=x.x.x.x。
func (s *Server) handleIPLookup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		writeErr(w, http.StatusBadRequest, "缺少 ip 参数")
		return
	}

	// 策略口径与管理台一致：用合并后的 Effective 视图（含旧字段迁移与 overlay）。
	view := s.buildPolicyView()
	idx, err := s.loadGeoIndex()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取地理集合失败: "+err.Error())
		return
	}
	match, err := policy.MatchIP(view.Effective, idx, ip)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	out := ipLookupView{
		IP:      match.IP,
		Matched: match.Matched,
		InAllow: match.InAllow,
		InDeny:  match.InDeny,
	}

	// fail2ban 封禁查询：查询失败只记录提示，不阻断策略命中结果的返回。
	if f2b.Available() {
		if st, serr := f2b.GetStatus(); serr == nil {
			for _, j := range st.Jails {
				for _, b := range j.BannedIPs {
					if strings.TrimSpace(b) == match.IP {
						if !out.Banned {
							out.Banned = true
						}
						out.BannedJails = append(out.BannedJails, j.Name)
						break
					}
				}
			}
		} else {
			out.F2BError = serr.Error()
		}
	} else {
		out.F2BError = "未找到 fail2ban-client（未安装 fail2ban）"
	}

	writeJSON(w, http.StatusOK, out)
}
