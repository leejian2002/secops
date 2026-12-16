package geo

// 集合命名：国家 → 省/州 → 城市，键用规范化 slug，展示名用库里的原始拼写。
//
// 为什么必须带层级：集合键原来只有国家码，把「江苏省」的集合写成 cn 后，
// 它和全国 CN 无法区分，还会互相覆盖。键只由实际选择推导，不同层级天然不同键：
//   CN            → cn
//   CN + Jiangsu  → cn-jiangsu
//   CN + Jiangsu + Nanjing → cn-jiangsu-nanjing

import (
	"fmt"
	"strings"
)

// Slug 把省/市名规范化成键片段：小写、非字母数字折叠成 -、去首尾 -。
// 例：Inner Mongolia → inner-mongolia；São Paulo → s-o-paulo。
func Slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	dash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
			continue
		}
		if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// CollectionKey 由实际选择推导集合键；城市必须有所属省（库里只有城市名时无法唯一定位）。
func CollectionKey(country, province, city string) (string, error) {
	cc := strings.ToUpper(strings.TrimSpace(country))
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return "", fmt.Errorf("国家代码必须是两位字母（ISO-3166 alpha-2）：%q", country)
	}
	ps := Slug(province)
	cs := Slug(city)
	if cs != "" && ps == "" {
		return "", fmt.Errorf("选了城市 %q 就必须同时选省/州：库里同名城市可能跨省，无法唯一定位", city)
	}
	key := strings.ToLower(cc)
	if ps != "" {
		key += "-" + ps
	}
	if cs != "" {
		key += "-" + cs
	}
	if len(key) > 64 {
		return "", fmt.Errorf("集合键过长（%d > 64）：%s", len(key), key)
	}
	return key, nil
}

// CollectionLabel 是给人看的形式：CN · Jiangsu · Nanjing。
func CollectionLabel(country, province, city string) string {
	parts := []string{strings.ToUpper(strings.TrimSpace(country))}
	if p := strings.TrimSpace(province); p != "" {
		parts = append(parts, p)
	}
	if c := strings.TrimSpace(city); c != "" {
		parts = append(parts, c)
	}
	return strings.Join(parts, " · ")
}

// SplitCollectionKey 取出国家码与 slug 片段，用于旧数据/无参数时的展示与分组。
// slug 本身可能含 -（inner-mongolia），因此片段只做展示，不反解省市边界。
func SplitCollectionKey(key string) (country string, rest string, ok bool) {
	k := strings.ToLower(strings.TrimSpace(key))
	if len(k) < 2 || k[0] < 'a' || k[0] > 'z' || k[1] < 'a' || k[1] > 'z' {
		return "", "", false
	}
	if len(k) == 2 {
		return strings.ToUpper(k), "", true
	}
	if k[2] != '-' {
		return "", "", false
	}
	return strings.ToUpper(k[:2]), k[3:], true
}

// ValidCollectionRef 校验层级引用：两位国家码 + 若干小写 slug 片段。
// 例：cn、cn-jiangsu、cn-jiangsu-nanjing、cn-inner-mongolia。
func ValidCollectionRef(ref string) bool {
	if len(ref) < 2 || len(ref) > 64 {
		return false
	}
	if ref[0] < 'a' || ref[0] > 'z' || ref[1] < 'a' || ref[1] > 'z' {
		return false
	}
	i := 2
	for i < len(ref) {
		if ref[i] != '-' {
			return false
		}
		i++
		start := i
		for i < len(ref) && ((ref[i] >= 'a' && ref[i] <= 'z') || (ref[i] >= '0' && ref[i] <= '9')) {
			i++
		}
		if i == start {
			return false
		}
	}
	return true
}

// NormalizeCollectionRef 把用户输入规范成“国家大写 + slug 小写”的引用：
// CN → cn 在查找时统一小写；这里返回展示/存储用的 CN、CN-jiangsu、CN-jiangsu-nanjing。
func NormalizeCollectionRef(ref string) string {
	ref = strings.TrimSpace(ref)
	if len(ref) < 2 {
		return ref
	}
	return strings.ToUpper(ref[:2]) + strings.ToLower(ref[2:])
}
