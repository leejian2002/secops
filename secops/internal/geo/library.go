package geo

// 多库管理：GeoLite2 的 Country / City / ASN 三份 CSV 各自安装、各自记录元数据。
//
// 为什么拆成三个 kind 而不是一个文件：三份库的用途与列不同（City 才有省/市，
// ASN 只有自治域号），合成一份会逼着下游每行都判类型。文件与元数据分开后，
// 策略条目可以明确写"按国家"还是"按 ASN"，缺库时也能指出到底缺哪一份。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 库类型。字符串会写进策略条目与状态键，保持小写稳定。
const (
	KindCountry = "country"
	KindCity    = "city"
	KindASN     = "asn"
)

// NormalizeKind 归一库类型；空值按 country（兼容旧调用）。
func NormalizeKind(kind string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "", KindCountry:
		return KindCountry, nil
	case KindCity:
		return KindCity, nil
	case KindASN:
		return KindASN, nil
	}
	return "", fmt.Errorf("库类型只支持 country|city|asn：%q", kind)
}

// EditionFor 返回 MaxMind 的下载 edition 名。
func EditionFor(kind string) string {
	switch kind {
	case KindCity:
		return "GeoLite2-City-CSV"
	case KindASN:
		return "GeoLite2-ASN-CSV"
	default:
		return "GeoLite2-Country-CSV"
	}
}

// FileName 是安装后的 CSV 文件名（固定，便于界面与文档指向）。
func FileName(kind string) string {
	return "geolite2-" + kind + ".csv"
}

// MetaPath 是元数据文件（构建日期、条数、安装时间）。
func MetaPath(dir, kind string) string {
	return filepath.Join(dir, FileName(kind)+".meta.json")
}

// Meta 描述一份已安装的库。界面靠它显示"哪天的库、多少条"。
type Meta struct {
	Kind        string    `json:"kind"`
	Edition     string    `json:"edition"`
	BuildDate   string    `json:"build_date,omitempty"`
	Blocks      int       `json:"blocks"`
	SizeBytes   int64     `json:"size_bytes,omitempty"`
	InstalledAt time.Time `json:"installed_at"`
}

// Install 原子写入指定库的转换结果，返回落盘路径。
// 权限 0644：公共地理数据，不含凭据。
func Install(dir, kind string, data []byte) (string, error) {
	k, err := NormalizeKind(kind)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, FileName(k))
	tmp := dst + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return dst, nil
}

// SaveMeta 原子写入元数据；缺库/缺字段时界面能据此说清状态。
func SaveMeta(dir string, m Meta) error {
	if m.InstalledAt.IsZero() {
		m.InstalledAt = time.Now().UTC()
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	dst := MetaPath(dir, m.Kind)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// LoadMeta 读元数据；不存在返回零值（界面显示"未安装"）。
func LoadMeta(dir, kind string) (Meta, error) {
	k, err := NormalizeKind(kind)
	if err != nil {
		return Meta{}, err
	}
	b, err := os.ReadFile(MetaPath(dir, k))
	if err != nil {
		if os.IsNotExist(err) {
			return Meta{Kind: k, Edition: EditionFor(k)}, nil
		}
		return Meta{}, err
	}
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil {
		return Meta{}, fmt.Errorf("元数据损坏 %s: %w", MetaPath(dir, k), err)
	}
	if m.Kind == "" {
		m.Kind = k
	}
	if m.Edition == "" {
		m.Edition = EditionFor(k)
	}
	return m, nil
}
