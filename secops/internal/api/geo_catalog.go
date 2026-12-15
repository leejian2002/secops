// geo_catalog.go：从已装的 GeoLite2 CSV 里读出「有哪些国家 / ASN」供界面做下拉。
//
// 为什么不在前端内置国家表：库里实际能生成哪些国家/ASN 才是有意义的选项；
// 内置表会和库版本脱节，用户选了库里没有的国家只能得到“生成出 0 条”的失败。
// CSV 动辄几十万行，所以按文件大小+修改时间缓存，库一换自动失效。

package api

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"secops/internal/geo"
)

// geoCatalog 是一份库的“可选项清单”：国家码→国家名、ASN→机构名。
// Rows 是同一目标在库里出现多少行（网段记录），用来判断某个已生成集合
// 是不是“只筛了省/市”的残缺集合：条数远小于库内行数时给出警告。
type geoCatalog struct {
	Countries   map[string]string
	ASNs        map[int]string
	CountryRows map[string]int
	ASNRows     map[int]int
	// file / sig 用于缓存失效：路径、大小、修改时间任一变化都重新解析。
	file string
	sig  string
}

func emptyGeoCatalog() geoCatalog {
	return geoCatalog{
		Countries:   map[string]string{},
		ASNs:        map[int]string{},
		CountryRows: map[string]int{},
		ASNRows:     map[int]int{},
	}
}

// geoCatalogFor 返回指定库的选项清单（有缓存）。库不存在时返回空清单而不是错误：
// 界面需要区分“库没装”和“库读坏了”，前者用 present 判断。
func (s *Server) geoCatalogFor(kind string) (geoCatalog, error) {
	file := s.geoFileForKind(kind)
	fi, err := os.Stat(file)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return emptyGeoCatalog(), nil
	}
	sig := fmt.Sprintf("%s|%d|%d", file, fi.Size(), fi.ModTime().UnixNano())
	s.geoCatMu.Lock()
	defer s.geoCatMu.Unlock()
	if c, ok := s.geoCat[kind]; ok && c.sig == sig {
		return c, nil
	}
	c, err := readGeoCatalog(file, kind)
	if err != nil {
		return c, err
	}
	c.file, c.sig = file, sig
	if s.geoCat == nil {
		s.geoCat = map[string]geoCatalog{}
	}
	s.geoCat[kind] = c
	return c, nil
}

// readGeoCatalog 流式读 CSV，只保留国家/ASN 两列，避免把整库读进内存。
func readGeoCatalog(path, kind string) (geoCatalog, error) {
	c := emptyGeoCatalog()
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()

	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	header, err := r.Read()
	if err != nil {
		if err == io.EOF {
			return c, nil
		}
		return c, fmt.Errorf("读取 %s 表头失败: %w", path, err)
	}
	idx := map[string]int{}
	for i, h := range header {
		idx[strings.TrimSpace(strings.TrimPrefix(h, "\uFEFF"))] = i
	}
	get := func(rec []string, i int) string {
		if i < 0 || i >= len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[i])
	}

	if kind == geo.KindASN {
		ai, ok := idx["asn"]
		if !ok {
			return c, fmt.Errorf("%s 不是 ASN 库：缺少 asn 列（应为 first_ip,last_ip,asn,as_name）", path)
		}
		ni := idx["as_name"]
		for {
			rec, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				// 单行坏数据不应让整份清单不可用；CSV 读到这里就停，保留已读部分。
				break
			}
			n, err := strconv.Atoi(get(rec, ai))
			if err != nil || n <= 0 {
				continue
			}
			c.ASNRows[n]++
			if _, ok := c.ASNs[n]; !ok {
				c.ASNs[n] = get(rec, ni)
			}
		}
		return c, nil
	}

	ci, ok := idx["country_code"]
	if !ok {
		return c, fmt.Errorf("%s 不是 Country/City 库：缺少 country_code 列", path)
	}
	ni := idx["country_name"]
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		cc := strings.ToUpper(get(rec, ci))
		if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
			continue
		}
		c.CountryRows[cc]++
		if _, ok := c.Countries[cc]; ok {
			continue
		}
		c.Countries[cc] = get(rec, ni)
	}
	return c, nil
}
