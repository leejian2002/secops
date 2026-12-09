// Package distro 解析 /etc/os-release，把发行版归一为包管理器家族。
//
// av install 与 fw install 共用这一份识别逻辑：同一台机器上两个安装器
// 对"这是什么发行版"必须给出同一个答案，否则排障时会出现互相矛盾的提示。
package distro

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// Info 是从 /etc/os-release 解析出的发行版信息。
type Info struct {
	ID        string `json:"id"`
	IDLike    string `json:"id_like,omitempty"`
	VersionID string `json:"version_id,omitempty"`
	Name      string `json:"name,omitempty"`
	Family    string `json:"family"`
}

// Detect 读取 /etc/os-release。
func Detect() (Info, error) {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return Info{}, fmt.Errorf("无法读取 /etc/os-release（非 Linux 或精简系统）: %w", err)
	}
	return Parse(string(b))
}

// Parse 解析 os-release 文本并归一发行版家族。
func Parse(text string) (Info, error) {
	kv := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		kv[strings.TrimSpace(k)] = v
	}
	if err := sc.Err(); err != nil {
		return Info{}, err
	}
	d := Info{ID: strings.ToLower(kv["ID"]), IDLike: strings.ToLower(kv["ID_LIKE"]),
		VersionID: kv["VERSION_ID"], Name: kv["NAME"]}
	d.Family = FamilyOf(d.ID, d.IDLike)
	if d.Family == "" {
		return d, fmt.Errorf("不支持或无法识别的发行版 ID=%q ID_LIKE=%q；请用 --distro 指定 debian|rhel|fedora|suse|arch|alpine", d.ID, d.IDLike)
	}
	return d, nil
}

// FamilyOf 把发行版 ID / ID_LIKE 映射到包管理器家族。
func FamilyOf(id, idLike string) string {
	has := func(s, tok string) bool {
		for _, f := range strings.Fields(s) {
			if f == tok {
				return true
			}
		}
		return false
	}
	switch id {
	case "debian", "ubuntu", "raspbian", "linuxmint", "kali", "pop", "deepin", "devuan":
		return "debian"
	case "fedora":
		return "fedora"
	case "rhel", "centos", "rocky", "almalinux", "ol", "amzn":
		return "rhel"
	case "opensuse-leap", "opensuse-tumbleweed", "sles", "suse":
		return "suse"
	case "arch", "manjaro", "endeavouros":
		return "arch"
	case "alpine":
		return "alpine"
	}
	switch {
	case has(idLike, "debian") || has(idLike, "ubuntu"):
		return "debian"
	case has(idLike, "fedora") || has(idLike, "rhel"):
		return "rhel"
	case has(idLike, "suse"):
		return "suse"
	case has(idLike, "arch"):
		return "arch"
	}
	return ""
}
