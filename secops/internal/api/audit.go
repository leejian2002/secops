// audit.go：审计日志查询、导出与哈希链校验。
//
// 审计是只读数据，但导出会把"谁在什么时候拿走了审计"本身记进链里；
// 查询/校验不写链，避免看一眼日志就产生一条记录。

package api

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"secops/internal/audit"
)

const (
	auditQueryMaxLines    = 500000
	auditExportMaxMatches = 100000
)

type auditFilter struct {
	Action string
	Actor  string
	Result string
	Q      string
	Since  time.Time
	Until  time.Time
}

func parseAuditFilter(r *http.Request) (auditFilter, error) {
	q := r.URL.Query()
	f := auditFilter{
		Action: strings.TrimSpace(q.Get("action")),
		Actor:  strings.TrimSpace(q.Get("actor")),
		Result: strings.TrimSpace(q.Get("result")),
		Q:      strings.TrimSpace(q.Get("q")),
	}
	parse := func(name string) (time.Time, error) {
		v := strings.TrimSpace(q.Get(name))
		if v == "" {
			return time.Time{}, nil
		}
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t, nil
		}
		if t, err := time.Parse("2006-01-02", v); err == nil {
			return t, nil
		}
		return time.Time{}, fmt.Errorf("%s 必须是 RFC3339 或 YYYY-MM-DD", name)
	}
	var err error
	if f.Since, err = parse("since"); err != nil {
		return f, err
	}
	if f.Until, err = parse("until"); err != nil {
		return f, err
	}
	if !f.Since.IsZero() && !f.Until.IsZero() && f.Since.After(f.Until) {
		return f, fmt.Errorf("since 不能晚于 until")
	}
	return f, nil
}

func (f auditFilter) match(e *audit.Entry, raw string) bool {
	if f.Action != "" && !strings.Contains(strings.ToLower(e.Action), strings.ToLower(f.Action)) {
		return false
	}
	if f.Actor != "" && !strings.Contains(strings.ToLower(e.Actor), strings.ToLower(f.Actor)) {
		return false
	}
	if f.Result != "" && !strings.EqualFold(e.Result, f.Result) {
		return false
	}
	if f.Q != "" && !strings.Contains(strings.ToLower(raw), strings.ToLower(f.Q)) {
		return false
	}
	if !f.Since.IsZero() || !f.Until.IsZero() {
		ts, err := time.Parse(time.RFC3339Nano, e.TS)
		if err != nil {
			return false
		}
		if !f.Since.IsZero() && ts.Before(f.Since) {
			return false
		}
		if !f.Until.IsZero() && ts.After(f.Until) {
			return false
		}
	}
	return true
}

// scanAudit 流式扫描审计文件。maxMatches=0 表示不限制命中数；maxLines 防止超大文件拖死管理面。
func scanAudit(path string, f auditFilter, maxMatches, maxLines int, fn func(e audit.Entry, raw string) error) (matched int, truncated bool, err error) {
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer file.Close()

	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 256*1024), 16*1024*1024)
	lineNo := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		lineNo++
		if maxLines > 0 && lineNo > maxLines {
			return matched, true, nil
		}
		var e audit.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			// 坏行不影响查询；哈希链校验会单独指出。
			continue
		}
		if !f.match(&e, line) {
			continue
		}
		matched++
		if err := fn(e, line); err != nil {
			return matched, false, err
		}
		if maxMatches > 0 && matched >= maxMatches {
			return matched, true, nil
		}
	}
	return matched, false, sc.Err()
}

type auditQueryResp struct {
	Total     int               `json:"total"`
	Returned  int               `json:"returned"`
	Offset    int               `json:"offset"`
	Limit     int               `json:"limit"`
	Order     string            `json:"order"`
	Truncated bool              `json:"truncated"`
	Entries   []json.RawMessage `json:"entries"`
	Filters   map[string]string `json:"filters"`
}

func (s *Server) handleAuditQuery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	f, err := parseAuditFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	q := r.URL.Query()
	limit := 50
	if x, e := strconv.Atoi(q.Get("limit")); e == nil && x > 0 {
		limit = x
	}
	if limit > 1000 {
		limit = 1000
	}
	offset := 0
	if x, e := strconv.Atoi(q.Get("offset")); e == nil && x > 0 {
		offset = x
	}

	entries := []json.RawMessage{}
	// 审计文件按时间正序追加。倒序返回时，保留最后 offset+limit 条命中记录，
	// 扫描结束后反转再切片，即可得到「最新在前、offset 从最新开始计数」的分页。
	win := make([]json.RawMessage, 0, offset+limit)
	total, truncated, err := scanAudit(s.Paths.AuditPath, f, 0, auditQueryMaxLines, func(e audit.Entry, raw string) error {
		win = append(win, json.RawMessage(raw))
		if len(win) > offset+limit {
			win = win[1:]
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取审计失败: "+err.Error())
		return
	}
	// 反转窗口：最新的排最前
	for i, j := 0, len(win)-1; i < j; i, j = i+1, j-1 {
		win[i], win[j] = win[j], win[i]
	}
	// 跳过 offset 后取 limit 条
	if offset < len(win) {
		end := offset + limit
		if end > len(win) {
			end = len(win)
		}
		entries = append(entries, win[offset:end]...)
	}
	resp := auditQueryResp{
		Total: total, Returned: len(entries), Offset: offset, Limit: limit,
		Order: "desc", Truncated: truncated, Entries: entries,
		Filters: map[string]string{
			"action": f.Action, "actor": f.Actor, "result": f.Result, "q": f.Q,
			"since": r.URL.Query().Get("since"), "until": r.URL.Query().Get("until"),
		},
	}
	if truncated {
		resp.Filters["note"] = fmt.Sprintf("审计超过 %d 行，已截断；请用 action/actor/时间范围收窄", auditQueryMaxLines)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	out := map[string]any{"checked_at": time.Now().UTC().Format(time.RFC3339)}
	if _, err := os.Stat(s.Paths.AuditPath); os.IsNotExist(err) {
		out["valid"] = true
		out["entries"] = 0
		writeJSON(w, http.StatusOK, out)
		return
	}
	n, err := audit.Verify(s.Paths.AuditPath)
	out["entries"] = n
	if err != nil {
		out["valid"] = false
		out["error"] = err.Error()
	} else {
		out["valid"] = true
	}
	writeJSON(w, http.StatusOK, out)
}

// csvSafe 防止审计字段以 = + - @ 开头时被 Excel/Sheets 当公式执行。
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 GET")
		return
	}
	f, err := parseAuditFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "jsonl" {
		writeErr(w, http.StatusBadRequest, "format 只支持 csv|jsonl")
		return
	}
	stamp := time.Now().UTC().Format("20060102-1504")
	name := "secops-audit-" + stamp + "." + format
	w.Header().Set("Content-Type", map[string]string{
		"csv": "text/csv; charset=utf-8", "jsonl": "application/x-ndjson; charset=utf-8",
	}[format])
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"\"")

	var matched int
	var truncated bool
	switch format {
	case "csv":
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"seq", "ts", "actor", "action", "target", "result", "detail", "prev", "hash"})
		matched, truncated, err = scanAudit(s.Paths.AuditPath, f, auditExportMaxMatches, auditQueryMaxLines,
			func(e audit.Entry, raw string) error {
				detail, _ := json.Marshal(e.Detail)
				return cw.Write([]string{
					strconv.FormatInt(e.Seq, 10), csvSafe(e.TS), csvSafe(e.Actor), csvSafe(e.Action),
					csvSafe(e.Target), csvSafe(e.Result), csvSafe(string(detail)), csvSafe(e.Prev), csvSafe(e.Hash),
				})
			})
		cw.Flush()
		if err == nil {
			err = cw.Error()
		}
	default:
		matched, truncated, err = scanAudit(s.Paths.AuditPath, f, auditExportMaxMatches, auditQueryMaxLines,
			func(e audit.Entry, raw string) error {
				_, werr := w.Write([]byte(raw + "\n"))
				return werr
			})
	}
	if err != nil {
		// 已经开始写响应体时无法再改状态码，只能留下审计线索。
		s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "audit.export", Target: format, Result: "error",
			Detail: map[string]any{"error": err.Error(), "matched": matched}})
		return
	}
	s.Log.Append(audit.Entry{Actor: remoteActor(r), Action: "audit.export", Target: format, Result: "ok",
		Detail: map[string]any{
			"matched": matched, "truncated": truncated,
			"action": f.Action, "actor": f.Actor, "result": f.Result, "q": f.Q,
		}})
}
