package config

// MaxMind 凭据的运行时存储（管理台回填）。
//
// 与情报源 key 同样的理由：config.json 是 root:secops 0640 的基线，
// 凭据单独放 0600 文件，删掉即回基线。

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// MaxMind 是用户自己的 GeoLite2 账号信息。
type MaxMind struct {
	AccountID  string `json:"account_id,omitempty"`
	LicenseKey string `json:"license_key,omitempty"`
	Edition    string `json:"edition,omitempty"`
}

// MaxMindPath 返回凭据文件路径。
func MaxMindPath(stateDir string) string {
	return filepath.Join(stateDir, "maxmind.json")
}

// LoadMaxMind 读凭据；不存在返回空值。
func LoadMaxMind(stateDir string) (MaxMind, error) {
	var m MaxMind
	b, err := os.ReadFile(MaxMindPath(stateDir))
	if err != nil {
		if os.IsNotExist(err) {
			return m, nil
		}
		return m, err
	}
	if len(b) > 16<<10 {
		return m, os.ErrInvalid
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, err
	}
	return m, nil
}

// SaveMaxMind 原子写入，权限 0600。
func SaveMaxMind(stateDir string, m MaxMind) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return err
	}
	dst := MaxMindPath(stateDir)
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
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// GeoDataFile 返回默认的 GeoLite2 转换结果路径（country 库，兼容旧调用）。
func GeoDataFile(stateDir string) string {
	return GeoLibraryFile(stateDir, "country")
}

// GeoLibraryFile 返回指定库的安装路径；kind 只取 country|city|asn。
func GeoLibraryFile(stateDir, kind string) string {
	return filepath.Join(stateDir, "geo", "geolite2-"+kind+".csv")
}
