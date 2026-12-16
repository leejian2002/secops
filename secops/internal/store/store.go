// Package store 提供运行期状态（情报条目、GeoIP 集合、最近一次应用记录）的持久化。
//
// 状态存在单个 SQLite 数据库（WAL）里，一次 Save 是一个事务：要么全写进去，要么一条不改，
// 等价于旧版"临时文件 → fsync → rename"的原子语义。驱动用 modernc.org/sqlite（纯 Go，
// 无 cgo），因此 make build 与 GOOS/GOARCH 交叉编译都不需要 C 工具链。
//
// 进程锁（Lock）保持旧版的锁文件语义，供调用方在多个写者之间串行化；Load/Save 本身
// 依赖 SQLite 的事务与 busy_timeout 保证读写一致。
//
// 升级：首次 Load 时若数据库不存在而旧版 <dir>/state.json 存在，会先把 JSON 全量导入
// 数据库，成功后再把旧文件改名为 state.json.migrated（不删除，仍可人工回退）。
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// FeedState 是一个情报源的落地状态。
type FeedState struct {
	URL       string    `json:"url"`
	License   string    `json:"license"`
	ETag      string    `json:"etag,omitempty"`
	Shasum    string    `json:"sha256,omitempty"`
	Count     int       `json:"count"`
	UpdatedAt time.Time `json:"updated_at"`
	LastError string    `json:"last_error,omitempty"`
	// Entries 归一化后的 CIDR 文本（v4 与 v6 混存，渲染时按族拆分）
	Entries []string `json:"entries"`
}

// GeoParams 是集合生成时的实际选择：国家必填，省/市可空。
// 旧集合没有这段信息（nil），无法判断它到底是全国还是某个省。
type GeoParams struct {
	Country  string `json:"country,omitempty"`
	Province string `json:"province,omitempty"`
	City     string `json:"city,omitempty"`
}

// GeoState 是一个 GeoIP 集合（按国家或国家+省州/城市聚合后）。
type GeoState struct {
	Key     string     `json:"key"`
	Mode    string     `json:"mode"`
	Source  string     `json:"source"`
	BuiltAt time.Time  `json:"built_at"`
	Entries []string   `json:"entries"`
	Params  *GeoParams `json:"params,omitempty"`
}

// ApplyRecord 记录最近一次规则生效，便于"重启后知道上一版长什么样"。
type ApplyRecord struct {
	SnapshotID string         `json:"snapshot_id"`
	Table      string         `json:"table"`
	At         time.Time      `json:"at"`
	Counts     map[string]int `json:"counts"`
}

// State 是全部运行期状态。
type State struct {
	Version int                  `json:"version"`
	Feeds   map[string]FeedState `json:"feeds"`
	Geo     map[string]GeoState  `json:"geo"`
	Apply   *ApplyRecord         `json:"apply,omitempty"`
}

const (
	driverName    = "sqlite"
	legacyName    = "state.json"
	legacyBackupS = legacyName + ".migrated"
)

var schema = []string{
	`CREATE TABLE IF NOT EXISTS meta (
		key   TEXT PRIMARY KEY,
		value TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS feeds (
		name        TEXT PRIMARY KEY,
		url         TEXT NOT NULL,
		license     TEXT NOT NULL,
		etag        TEXT NOT NULL,
		sha256      TEXT NOT NULL,
		entry_count INTEGER NOT NULL,
		updated_at  TEXT NOT NULL,
		last_error  TEXT NOT NULL,
		entries     TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS geo (
		geo_key  TEXT PRIMARY KEY,
		mode     TEXT NOT NULL,
		source   TEXT NOT NULL,
		built_at TEXT NOT NULL,
		entries  TEXT NOT NULL,
		params   TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE TABLE IF NOT EXISTS apply_record (
		id          INTEGER PRIMARY KEY CHECK (id = 1),
		snapshot_id TEXT NOT NULL,
		table_name  TEXT NOT NULL,
		applied_at  TEXT NOT NULL,
		counts      TEXT NOT NULL
	)`,
}

func emptyState() *State {
	return &State{Version: 1, Feeds: map[string]FeedState{}, Geo: map[string]GeoState{}}
}

func normalize(s *State) {
	if s.Version == 0 {
		s.Version = 1
	}
	if s.Feeds == nil {
		s.Feeds = map[string]FeedState{}
	}
	if s.Geo == nil {
		s.Geo = map[string]GeoState{}
	}
}

// legacyPath 返回与状态库同目录的旧版 JSON 文件路径。
func legacyPath(path string) string {
	return filepath.Join(filepath.Dir(path), legacyName)
}

// dsn 生成 modernc.org/sqlite 的连接串：WAL + 10s busy_timeout + FULL 同步。
func dsn(path string) string {
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	if runtime.GOOS == "windows" && !strings.HasPrefix(u.Path, "/") {
		u.Path = "/" + u.Path
	}
	u.RawQuery = "_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(2)"
	return u.String()
}

func open(path string) (*sql.DB, error) {
	db, err := sql.Open(driverName, dsn(path))
	if err != nil {
		return nil, err
	}
	// 每次操作都是短连接；单连接可以避免本进程内多个连接互相争锁。
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func ensureSchema(db *sql.DB) error {
	for _, stmt := range schema {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	// 兼容老库：geo.params 是新增列，缺了就补上（旧行默认空 = 参数不可考）。
	rows, err := db.Query(`PRAGMA table_info(geo)`)
	if err != nil {
		return err
	}
	hasParams := false
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		if name == "params" {
			hasParams = true
		}
	}
	rows.Close()
	if !hasParams {
		if _, err := db.Exec(`ALTER TABLE geo ADD COLUMN params TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	return nil
}

// ensureFile 预创建 0600 的数据库文件，避免 SQLite 按 umask 建出 0644。
func ensureFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// chmodSidecars 尽力收紧 WAL/SHM 的权限；系统通常会在最后一个连接关闭时删除它们。
func chmodSidecars(path string) {
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Chmod(path+suffix, 0o600)
	}
}

func timeText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		if t2, e2 := time.Parse(time.RFC3339, s); e2 == nil {
			return t2
		}
		return time.Time{}
	}
	return t
}

func jsonText(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodeStrings(s string, dst *[]string) error {
	if s == "" || s == "null" {
		*dst = nil
		return nil
	}
	return json.Unmarshal([]byte(s), dst)
}

// Load 读取状态；数据库与旧版 state.json 都不存在时返回空状态。
// 若数据库尚未初始化而旧版 JSON 存在，会先完成一次性导入。
func Load(path string) (*State, error) {
	if _, err := os.Stat(path); err == nil {
		return loadDatabase(path)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	legacy := legacyPath(path)
	if _, err := os.Stat(legacy); err == nil {
		st, ierr := importLegacy(path, legacy)
		if ierr == nil {
			return st, nil
		}
		if !errors.Is(ierr, os.ErrNotExist) {
			return nil, ierr
		}
		// 另一进程刚好完成迁移并改名了旧文件：回读数据库，别返回空状态。
		if _, derr := os.Stat(path); derr == nil {
			return loadDatabase(path)
		}
		return nil, ierr
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return emptyState(), nil
}

func loadDatabase(path string) (*State, error) {
	db, err := open(path)
	if err != nil {
		return nil, fmt.Errorf("打开状态库 %s: %w", path, err)
	}
	defer db.Close()

	st, initialized, err := loadState(db)
	if err != nil {
		return nil, fmt.Errorf("读取状态库 %s: %w", path, err)
	}
	if !initialized {
		// 上次升级可能只建了空库就中断了：旧文件还在就再导一次。
		legacy := legacyPath(path)
		if _, lerr := os.Stat(legacy); lerr == nil {
			lst, rerr := readLegacy(legacy)
			if rerr != nil {
				return nil, rerr
			}
			if serr := saveState(db, lst); serr != nil {
				return nil, fmt.Errorf("迁移旧状态到 %s 失败（旧文件保留）: %w", path, serr)
			}
			markMigrated(legacy)
			_ = os.Chmod(path, 0o600)
			chmodSidecars(path)
			return lst, nil
		}
	}
	_ = os.Chmod(path, 0o600)
	chmodSidecars(path)
	return st, nil
}

// Save 在一个事务里整体替换状态。
func (s *State) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	if err := ensureFile(path); err != nil {
		return err
	}
	db, err := open(path)
	if err != nil {
		return fmt.Errorf("打开状态库 %s: %w", path, err)
	}
	defer db.Close()
	if err := ensureSchema(db); err != nil {
		return err
	}
	if err := saveState(db, s); err != nil {
		return err
	}
	_ = os.Chmod(path, 0o600)
	chmodSidecars(path)
	return nil
}

func loadState(db *sql.DB) (*State, bool, error) {
	if err := ensureSchema(db); err != nil {
		return nil, false, err
	}
	st := emptyState()

	initialized := true
	var version string
	err := db.QueryRow(`SELECT value FROM meta WHERE key = 'state_version'`).Scan(&version)
	switch {
	case err == nil:
		if n, e := strconv.Atoi(version); e == nil {
			st.Version = n
		}
	case errors.Is(err, sql.ErrNoRows):
		initialized = false
	default:
		return nil, false, err
	}

	rows, err := db.Query(`SELECT name, url, license, etag, sha256, entry_count, updated_at, last_error, entries FROM feeds`)
	if err != nil {
		return nil, false, err
	}
	for rows.Next() {
		var name string
		var f FeedState
		var updated, entries string
		if err := rows.Scan(&name, &f.URL, &f.License, &f.ETag, &f.Shasum, &f.Count, &updated, &f.LastError, &entries); err != nil {
			rows.Close()
			return nil, false, err
		}
		f.UpdatedAt = parseTime(updated)
		if err := decodeStrings(entries, &f.Entries); err != nil {
			rows.Close()
			return nil, false, fmt.Errorf("情报源 %s 的 entries 损坏: %w", name, err)
		}
		st.Feeds[name] = f
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, false, err
	}
	rows.Close()

	geoRows, err := db.Query(`SELECT geo_key, mode, source, built_at, entries, params FROM geo`)
	if err != nil {
		return nil, false, err
	}
	for geoRows.Next() {
		var g GeoState
		var built, entries, params string
		if err := geoRows.Scan(&g.Key, &g.Mode, &g.Source, &built, &entries, &params); err != nil {
			geoRows.Close()
			return nil, false, err
		}
		g.BuiltAt = parseTime(built)
		if err := decodeStrings(entries, &g.Entries); err != nil {
			geoRows.Close()
			return nil, false, fmt.Errorf("GeoIP 集合 %s 的 entries 损坏: %w", g.Key, err)
		}
		if strings.TrimSpace(params) != "" {
			var gp GeoParams
			if err := json.Unmarshal([]byte(params), &gp); err != nil {
				geoRows.Close()
				return nil, false, fmt.Errorf("GeoIP 集合 %s 的 params 损坏: %w", g.Key, err)
			}
			g.Params = &gp
		}
		st.Geo[g.Key] = g
	}
	if err := geoRows.Err(); err != nil {
		geoRows.Close()
		return nil, false, err
	}
	geoRows.Close()

	var ar ApplyRecord
	var applied, counts string
	err = db.QueryRow(`SELECT snapshot_id, table_name, applied_at, counts FROM apply_record WHERE id = 1`).
		Scan(&ar.SnapshotID, &ar.Table, &applied, &counts)
	switch {
	case err == nil:
		ar.At = parseTime(applied)
		if counts != "" && counts != "null" {
			if err := json.Unmarshal([]byte(counts), &ar.Counts); err != nil {
				return nil, false, fmt.Errorf("apply.counts 损坏: %w", err)
			}
		}
		st.Apply = &ar
	case errors.Is(err, sql.ErrNoRows):
		st.Apply = nil
	default:
		return nil, false, err
	}

	return st, initialized, nil
}

func saveState(db *sql.DB, s *State) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, stmt := range []string{
		`DELETE FROM feeds`,
		`DELETE FROM geo`,
		`DELETE FROM apply_record`,
		`DELETE FROM meta`,
	} {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}

	version := s.Version
	if version == 0 {
		version = 1
	}
	if _, err := tx.Exec(`INSERT INTO meta(key, value) VALUES ('state_version', ?)`, strconv.Itoa(version)); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO meta(key, value) VALUES ('schema_version', '1')`); err != nil {
		return err
	}

	for name, f := range s.Feeds {
		entries, err := jsonText(f.Entries)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO feeds(name, url, license, etag, sha256, entry_count, updated_at, last_error, entries)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			name, f.URL, f.License, f.ETag, f.Shasum, f.Count, timeText(f.UpdatedAt), f.LastError, entries); err != nil {
			return err
		}
	}
	for key, g := range s.Geo {
		entries, err := jsonText(g.Entries)
		if err != nil {
			return err
		}
		params := ""
		if g.Params != nil {
			b, err := json.Marshal(g.Params)
			if err != nil {
				return err
			}
			params = string(b)
		}
		if _, err := tx.Exec(`INSERT INTO geo(geo_key, mode, source, built_at, entries, params) VALUES (?, ?, ?, ?, ?, ?)`,
			key, g.Mode, g.Source, timeText(g.BuiltAt), entries, params); err != nil {
			return err
		}
	}
	if s.Apply != nil {
		counts, err := jsonText(s.Apply.Counts)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO apply_record(id, snapshot_id, table_name, applied_at, counts)
			VALUES (1, ?, ?, ?, ?)`,
			s.Apply.SnapshotID, s.Apply.Table, timeText(s.Apply.At), counts); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func readLegacy(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := emptyState()
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("旧版状态文件损坏 %s（数据库未写入，原文件保留）: %w", path, err)
	}
	normalize(s)
	return s, nil
}

func importLegacy(path, legacy string) (*State, error) {
	st, err := readLegacy(legacy)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	if err := ensureFile(path); err != nil {
		return nil, err
	}
	db, err := open(path)
	if err != nil {
		return nil, fmt.Errorf("创建状态库 %s: %w", path, err)
	}
	defer db.Close()
	if err := ensureSchema(db); err != nil {
		return nil, err
	}
	if err := saveState(db, st); err != nil {
		// 事务已回滚，旧 JSON 原样保留；下次 Load 会因库未初始化再试。
		return nil, fmt.Errorf("迁移旧状态到 %s 失败（旧文件保留）: %w", path, err)
	}
	_ = os.Chmod(path, 0o600)
	chmodSidecars(path)
	markMigrated(legacy)
	return st, nil
}

// markMigrated 保留旧文件副本，避免升级后误以为数据丢了；重名时加时间戳。
func markMigrated(legacy string) {
	backup := filepath.Join(filepath.Dir(legacy), legacyBackupS)
	if _, err := os.Stat(backup); err == nil {
		backup = fmt.Sprintf("%s-%d", backup, time.Now().UnixNano())
	}
	_ = os.Rename(legacy, backup)
}

// Lock 获取状态互斥锁，返回解锁函数。
func Lock(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, ".state.lock")
	for i := 0; i < 50; i++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			f.Close()
			return func() { os.Remove(path) }, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		// 陈旧锁：持有超过 30s 视为残留
		if st, serr := os.Stat(path); serr == nil && time.Since(st.ModTime()) > 30*time.Second {
			os.Remove(path)
			continue
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil, fmt.Errorf("获取状态锁超时（%s）", path)
}
