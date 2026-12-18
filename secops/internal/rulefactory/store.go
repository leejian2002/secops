package rulefactory

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// 草案状态。
const (
	StatusPending  = "pending"  // 已通过干跑，等待人工 approve
	StatusShadow   = "shadow"   // 已写入 fail2ban，log-only 影子期
	StatusLive     = "live"     // 已人工 promote，真正封禁
	StatusRejected = "rejected" // 解析/校验/干跑任一失败
)

// Gate 记录 fail2ban-regex 干跑结果。
type Gate struct {
	Name    string `json:"name"`
	Matched int    `json:"matched"`
	Missed  int    `json:"missed"`
	Passed  bool   `json:"passed"`
	Error   string `json:"error,omitempty"`
}

// Record 是一条草案的完整生命周期记录（落盘于 <state>/ai-drafts/<id>.json）。
type Record struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Actor     string    `json:"actor"`
	Status    string    `json:"status"`

	Provider   string `json:"provider"` // endpoint host，绝不存完整 URL/key
	Model      string `json:"model"`
	DurationMS int64  `json:"duration_ms"`
	// token 用量（上游返回时才有；部分兼容服务不返回 usage）。
	PromptTokens     int    `json:"prompt_tokens,omitempty"`
	CompletionTokens int    `json:"completion_tokens,omitempty"`
	TotalTokens      int    `json:"total_tokens,omitempty"`
	TotalLines       int    `json:"total_lines,omitempty"`
	SampleLines      int    `json:"sample_lines"`
	SampleSHA256     string `json:"sample_sha256"`
	// SampleText 是发给模型的采样日志正文（已脱敏），用于界面展示"即将发给 AI 的日志"。
	SampleText      string `json:"sample_text,omitempty"`
	// 聚类统计：只保留脱敏模板与计数，不保留原始行。
	ClusterTotal  int              `json:"cluster_total,omitempty"`
	ClusterPicked int              `json:"cluster_picked,omitempty"`
	Clusters      []ClusterSummary `json:"clusters,omitempty"`

	Draft      Draft  `json:"draft"`
	FilterText string `json:"filter_text,omitempty"`
	JailShadow string `json:"jail_shadow,omitempty"`
	JailLive   string `json:"jail_live,omitempty"`
	NFTPreview string `json:"nft_preview,omitempty"`
	Gate       Gate   `json:"gate"`
	DryRunLog  string `json:"dry_run_log,omitempty"`

	InstalledFilter string     `json:"installed_filter,omitempty"`
	InstalledJail   string     `json:"installed_jail,omitempty"`
	ApprovedAt      *time.Time `json:"approved_at,omitempty"`
	LiveAt          *time.Time `json:"live_at,omitempty"`
	ShadowUntil     *time.Time `json:"shadow_until,omitempty"`
	Error           string     `json:"error,omitempty"`
	Warnings        []string   `json:"warnings,omitempty"`
}

// DraftDir 返回草案目录。
func DraftDir(stateDir string) string { return filepath.Join(stateDir, "ai-drafts") }

// NewID 生成"时间戳-随机后缀"的可读 ID。
func NewID(now time.Time) string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand 失败极罕见；退回时间纳秒，保证仍然唯一到秒级以下。
		return fmt.Sprintf("%s-%08x", now.UTC().Format("20060102T150405Z"), uint32(now.UnixNano()))
	}
	return fmt.Sprintf("%s-%s", now.UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}

// SaveRecord 原子写入单条记录（0600）。
func SaveRecord(stateDir string, r Record) error {
	if r.ID == "" {
		return fmt.Errorf("记录缺少 id")
	}
	r.UpdatedAt = time.Now().UTC()
	dir := DraftDir(stateDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dst := filepath.Join(dir, r.ID+".json")
	tmp := dst + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	prune(stateDir, 200)
	return nil
}

// LoadRecord 读取单条记录；ID 只允许字母数字与 - _。
func LoadRecord(stateDir, id string) (Record, error) {
	var r Record
	if id == "" || strings.ContainsAny(id, `/\\.`) || id != filepath.Base(id) {
		return r, fmt.Errorf("草案 ID 非法: %q", id)
	}
	p := filepath.Join(DraftDir(stateDir), id+".json")
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return r, fmt.Errorf("草案 %q 不存在", id)
		}
		return r, err
	}
	if len(b) > 512<<10 {
		return r, fmt.Errorf("草案文件异常过大（%d 字节）", len(b))
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("草案文件解析失败: %w", err)
	}
	return r, nil
}

// ListRecords 返回全部记录（按创建时间倒序）。损坏的文件会被跳过并计数。
func ListRecords(stateDir string) ([]Record, int, error) {
	dir := DraftDir(stateDir)
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	var out []Record
	corrupt := 0
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		r, err := LoadRecord(stateDir, id)
		if err != nil {
			corrupt++
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, corrupt, nil
}

// prune 只保留最近 keep 条，避免草案目录无限增长。
func prune(stateDir string, keep int) {
	recs, _, err := ListRecords(stateDir)
	if err != nil || len(recs) <= keep {
		return
	}
	for _, r := range recs[keep:] {
		_ = os.Remove(filepath.Join(DraftDir(stateDir), r.ID+".json"))
	}
}
