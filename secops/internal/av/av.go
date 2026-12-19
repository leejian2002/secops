// Package av 封装 ClamAV 的调用、命中处置、隔离区与还原。
//
// 设计原则：
//   - 默认隔离，不默认删除；系统路径（/bin /usr/bin /lib ...）与"正在运行的可执行文件"永不删除。
//   - 隔离文件权限 0000，元数据（原路径/属主/权限/mtime/hash）完整记录，可精确还原。
//   - 所有外部命令走参数数组，不拼 shell。
package av

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// Engine 是一个可用扫描引擎的命令行形态。
type Engine struct {
	Bin  string
	Args []string
	Kind string // clamdscan | clamscan
	// Conf 是 clamdscan 要用的 clamd.conf。源码安装的 clamdscan 不在默认 PATH 里，
	// 由 Detect 显式带上配置路径，避免 1.4.x 取不到 LocalSocket（--socket 已取消）。
	Conf string
}

func (e Engine) String() string { return e.Kind + "(" + e.Bin + ")" }

// Detect 探测本机扫描引擎：优先 clamdscan（复用常驻 clamd，避免每次加载 1.2 GiB 库）。
//
// 源码安装（av install --from-source）装在 /opt/clamav，不在默认 PATH 里；
// 只要配置已生成，就优先用源码版，保证 secops 后续扫描走的就是刚装的那套。
func Detect() (Engine, error) {
	conf := sourceClamdConf()
	if p, ok := sourceBinary("clamdscan"); ok && conf != "" {
		return Engine{Bin: p, Kind: "clamdscan", Conf: conf}, nil
	}
	if p, err := exec.LookPath("clamdscan"); err == nil {
		return Engine{Bin: p, Kind: "clamdscan"}, nil
	}
	if p, ok := sourceBinary("clamscan"); ok {
		return Engine{Bin: p, Kind: "clamscan"}, nil
	}
	if p, err := exec.LookPath("clamscan"); err == nil {
		return Engine{Bin: p, Kind: "clamscan"}, nil
	}
	return Engine{}, fmt.Errorf("未找到 clamdscan/clamscan；请先安装 ClamAV（sudo secops av install，见 README 6.9）")
}

// Hit 是一条命中。
type Hit struct {
	Path      string `json:"path"`
	Signature string `json:"signature"`
	Engine    string `json:"engine"`
	Raw       string `json:"raw"`
}

// Scan 扫描单个路径，解析 "FOUND" 行。
func Scan(e Engine, path string, maxFileSizeMB int) ([]Hit, error) {
	args := []string{}
	switch e.Kind {
	case "clamdscan":
		// --fdpass 解决 clamd 无权限读用户文件的问题；--multiscan 并行提交
		if e.Conf != "" {
			args = append(args, "--config-file="+e.Conf)
		}
		args = append(args, "--fdpass", "--multiscan", "--no-summary")
	case "clamscan":
		args = append(args, "--recursive", "--no-summary")
	}
	if maxFileSizeMB > 0 {
		args = append(args, fmt.Sprintf("--max-filesize=%dM", maxFileSizeMB))
	}
	args = append(args, path)

	cmd := exec.Command(e.Bin, args...)
	out, err := cmd.CombinedOutput()
	text := string(out)
	hits := parseHits(text, e.Kind)
	// clamscan 命中时退出码为 1；只有非 0/1 才是真失败
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			if code := ee.ExitCode(); code == 0 || code == 1 {
				return hits, nil
			}
		}
		return hits, fmt.Errorf("扫描执行失败: %v: %s", err, strings.TrimSpace(text))
	}
	return hits, nil
}

func parseHits(out, kind string) []Hit {
	var hits []Hit
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasSuffix(line, " FOUND") {
			continue
		}
		body := strings.TrimSuffix(line, " FOUND")
		i := strings.LastIndex(body, ": ")
		if i < 0 {
			continue
		}
		hits = append(hits, Hit{
			Path:      body[:i],
			Signature: strings.TrimSpace(body[i+2:]),
			Engine:    kind,
			Raw:       line,
		})
	}
	return hits
}

// 系统关键路径：命中后只隔离，绝不删除。
// /etc 整体受保护是刻意的：配置被删=服务再也起不来，而隔离是可还原的。
var protectedPrefixes = []string{
	"/bin/", "/sbin/", "/lib/", "/lib64/", "/usr/bin/", "/usr/sbin/",
	"/usr/lib/", "/usr/lib64/", "/usr/local/bin/", "/usr/local/sbin/",
	"/boot/", "/etc/", "/root/", "/proc/", "/sys/", "/dev/",
}

// IsProtectedPath 判断是否属于"永不自删"的路径。
// 用 path.Clean（始终以 / 分隔）而非 filepath.Clean：这些是 Unix 系统路径，
// filepath.Clean 在 Windows 会转成反斜杠导致前缀匹配失效。
func IsProtectedPath(p string) bool {
	clean := path.Clean(p)
	for _, pre := range protectedPrefixes {
		if strings.HasPrefix(clean+"/", pre) {
			return true
		}
	}
	return false
}

// Decide 决定处置动作。action 来自配置（quarantine|delete|alert）。
// 保护路径一律降级为 quarantine，保证"错也不至于把系统删坏"。
func Decide(action, path string) (string, string) {
	switch action {
	case "delete":
		if IsProtectedPath(path) {
			return "quarantine", "系统路径受保护：已强制降级为隔离"
		}
		return "delete", ""
	case "alert":
		return "alert", ""
	default:
		return "quarantine", ""
	}
}

// FileSHA256 计算文件哈希。
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Finding 是隔离区里的一条记录。
type Finding struct {
	ID         string     `json:"id"`
	Path       string     `json:"path"`
	Signature  string     `json:"signature"`
	Engine     string     `json:"engine"`
	Size       int64      `json:"size"`
	SHA256     string     `json:"sha256"`
	Mode       uint32     `json:"mode"`
	MTime      time.Time  `json:"mtime"`
	UID        int        `json:"uid"`
	GID        int        `json:"gid"`
	Action     string     `json:"action"`
	Note       string     `json:"note,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	RestoredAt *time.Time `json:"restored_at,omitempty"`
}

// Quarantine 是隔离区。
type Quarantine struct {
	Dir string
}

func (q Quarantine) metaPath(id string) string { return filepath.Join(q.Dir, id, "meta.json") }

func (q Quarantine) payloadPath(id string) string {
	return filepath.Join(q.Dir, id, "file.bin")
}

// Add 把命中文件移入隔离区，并记录完整元数据。
func (q Quarantine) Add(hit Hit, action, note string) (Finding, error) {
	st, err := os.Lstat(hit.Path)
	if err != nil {
		return Finding{}, fmt.Errorf("读取命中文件失败: %w", err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		// 符号链接只记录不搬运（避免把链接目标误当坏文件搬走）
		return Finding{}, fmt.Errorf("%s 是符号链接，跳过隔离（请人工确认）", hit.Path)
	}
	sum, err := FileSHA256(hit.Path)
	if err != nil {
		return Finding{}, err
	}
	uid, gid := owner(hit.Path)

	id := time.Now().UTC().Format("20060102T150405Z") + "-" + sum[:8]
	dir := filepath.Join(q.Dir, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Finding{}, err
	}

	if err := moveFile(hit.Path, q.payloadPath(id)); err != nil {
		os.RemoveAll(dir)
		return Finding{}, fmt.Errorf("隔离搬运失败: %w", err)
	}
	// 0000：任何用户都读不到，防止被二次利用
	if err := os.Chmod(q.payloadPath(id), 0o000); err != nil {
		return Finding{}, err
	}

	f := Finding{
		ID: id, Path: hit.Path, Signature: hit.Signature, Engine: hit.Engine,
		Size: st.Size(), SHA256: sum, Mode: uint32(st.Mode().Perm()),
		MTime: st.ModTime(), UID: uid, GID: gid, Action: action, Note: note,
		CreatedAt: time.Now().UTC(),
	}
	b, _ := json.MarshalIndent(f, "", "  ")
	if err := os.WriteFile(q.metaPath(id), b, 0o600); err != nil {
		return f, err
	}
	return f, nil
}

func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	// 跨设备：复制 + 删除（先复制成功再删源，避免半路失败丢掉唯一副本）
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	out.Close()
	return os.Remove(src)
}

// List 列出隔离区记录。
func (q Quarantine) List() ([]Finding, error) {
	entries, err := os.ReadDir(q.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Finding
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		b, err := os.ReadFile(q.metaPath(e.Name()))
		if err != nil {
			continue
		}
		var f Finding
		if err := json.Unmarshal(b, &f); err != nil {
			continue
		}
		out = append(out, f)
	}
	return out, nil
}

// Get 读取单条记录。
func (q Quarantine) Get(id string) (Finding, error) {
	b, err := os.ReadFile(q.metaPath(id))
	if err != nil {
		return Finding{}, fmt.Errorf("隔离记录 %s 不存在: %w", id, err)
	}
	var f Finding
	if err := json.Unmarshal(b, &f); err != nil {
		return Finding{}, err
	}
	return f, nil
}

// Restore 精确还原：内容、属主、权限、mtime。
func (q Quarantine) Restore(id string, force bool) (Finding, error) {
	f, err := q.Get(id)
	if err != nil {
		return Finding{}, err
	}
	if f.RestoredAt != nil {
		return f, fmt.Errorf("该记录已于 %s 还原过", f.RestoredAt.Format(time.RFC3339))
	}
	if _, err := os.Lstat(f.Path); err == nil && !force {
		return f, fmt.Errorf("目标 %s 已存在，拒绝覆盖（如确认要用 --force）", f.Path)
	}
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o755); err != nil {
		return f, err
	}
	if err := os.Chmod(q.payloadPath(id), os.FileMode(f.Mode)&0o777); err != nil {
		return f, err
	}
	if err := moveFile(q.payloadPath(id), f.Path); err != nil {
		return f, err
	}
	restoreOwner(f.Path, f.UID, f.GID)
	if !f.MTime.IsZero() {
		os.Chtimes(f.Path, f.MTime, f.MTime)
	}
	now := time.Now().UTC()
	f.RestoredAt = &now
	b, _ := json.MarshalIndent(f, "", "  ")
	if err := os.WriteFile(q.metaPath(id), b, 0o600); err != nil {
		return f, err
	}
	return f, nil
}

// Purge 永久删除隔离内容（保留审计记录由调用方负责）。
func (q Quarantine) Purge(id string) error {
	if _, err := q.Get(id); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(q.Dir, id))
}
