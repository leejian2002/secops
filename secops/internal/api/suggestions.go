// suggestions.go：容器端口建议的读取与决策接口。
//
// 安全模型：建议本身不改策略；"接受"会写 overlay.json（机器增量）并立即走 apply，
// 因此仍然受 60s 确认窗口约束——误点可以回滚，不会在无人看管时静默生效。
package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"

	"secops/internal/policy"
	"secops/internal/suggest"
)

// specPath 是人的策略文件。
func (s *Server) specPath() string { return filepath.Join(s.Paths.PolicyDir, "fw.json") }

func (s *Server) overlayPath() string { return policy.OverlayPath(s.Paths.PolicyDir) }

// handleSuggestions 返回建议列表与待确认计数。
func (s *Server) handleSuggestions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	store, err := suggest.LoadStore(suggest.Path(s.Paths.StateDir))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at": store.GeneratedAt,
		"open":         suggest.OpenCount(store),
		"items":        store.Items,
	})
}

// handleSuggestScan 立即扫描一次（等价 secops suggest scan），只写建议文件。
func (s *Server) handleSuggestScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	spec, err := policy.LoadMerged(s.specPath(), s.overlayPath())
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读取策略失败: "+err.Error())
		return
	}
	store, err := suggest.ScanAndSave(s.Cfg, s.Paths, spec)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"open": suggest.OpenCount(store), "items": store.Items})
}

type acceptReq struct {
	ID    string   `json:"id"`
	CIDRs []string `json:"cidrs,omitempty"`
}

// handleSuggestAccept 接受一条建议：写 overlay → 编译 → apply（进入待确认）。
func (s *Server) handleSuggestAccept(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req acceptReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	if req.ID == "" {
		writeErr(w, http.StatusBadRequest, "缺少建议 id")
		return
	}

	res, ov, err := suggest.AcceptAndApply(s.Cfg, s.Paths, s.Log, req.ID, req.CIDRs, "web")
	if err != nil {
		code := http.StatusBadRequest
		switch {
		case errors.Is(err, suggest.ErrManual):
			code = http.StatusUnprocessableEntity
		case strings.Contains(err.Error(), "不存在"):
			code = http.StatusNotFound
		case strings.Contains(err.Error(), "已处理"):
			code = http.StatusConflict
		case strings.Contains(err.Error(), "应用失败"):
			code = http.StatusConflict
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"applied":  true,
		"pending":  res.Pending,
		"warnings": res.Warnings,
		"overlay":  ov,
	})
}

// handleSuggestDismiss 忽略一条建议（不产生任何规则变更）。
func (s *Server) handleSuggestDismiss(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	var req acceptReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	store, err := suggest.LoadStore(suggest.Path(s.Paths.StateDir))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	store, err = suggest.MarkDecision(store, req.ID, suggest.StatusDismissed, "")
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if err := suggest.SaveStore(suggest.Path(s.Paths.StateDir), store); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleSuggestUnblock 解封一条已接受的封禁端口建议：移除 overlay 中的端口封禁并重新应用。
func (s *Server) handleSuggestUnblock(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
        return
    }
    var req acceptReq
    if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(&req); err != nil {
        writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
        return
    }
    if req.ID == "" {
        writeErr(w, http.StatusBadRequest, "缺少建议 id")
        return
    }
    res, ov, err := suggest.UnblockAndApply(s.Cfg, s.Paths, s.Log, req.ID, "web")
    if err != nil {
        code := http.StatusBadRequest
        switch {
        case errors.Is(err, suggest.ErrManual):
            code = http.StatusUnprocessableEntity
        case strings.Contains(err.Error(), "不存在"):
            code = http.StatusNotFound
        case strings.Contains(err.Error(), "已处理") || strings.Contains(err.Error(), "无法解封") || strings.Contains(err.Error(), "不是封禁"):
            code = http.StatusConflict
        case strings.Contains(err.Error(), "应用失败"):
            code = http.StatusConflict
        }
        writeErr(w, code, err.Error())
        return
    }
    writeJSON(w, http.StatusOK, map[string]any{
        "unblocked": true,
        "pending":   res.Pending,
        "overlay":   ov,
    })
}
