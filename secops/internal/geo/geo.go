// Package geo 把 GeoIP CSV（DB-IP City Lite / 同格式）转成 nftables 集合。
//
// 许可：DB-IP City Lite 为 CC BY 4.0，随产品分发需在使用处署名
// "IP Geolocation by DB-IP"（Web 页与文档都要挂）。
//
// 精度提醒：CSV 里的省/市字段来自库商推断，实际准确率远低于国家级，
// 因此省市级默认只做"观察"，要用于封禁必须显式开启（见方案 §5.2.5）。
package geo

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"secops/internal/netutil"
)

// Options 控制筛选。
type Options struct {
	Country    string // ISO-3166 alpha-2，大写；空表示不限
	Province   string // 州/省名，精确匹配（大小写不敏感）；空表示不限
	City       string // 市名，精确匹配（大小写不敏感）；只有 City 库才有该列
	SkipHeader bool
	// MaxEntries 安全上限，防止把 /0 之类的坏行塞进集合
	MaxEntries int
}

// Build 解析 CSV 并返回聚合后的前缀集合。
// 返回值：前缀、匹配行数、总行数。
func Build(r io.Reader, o Options) ([]netip.Prefix, int, int, error) {
	if o.MaxEntries <= 0 {
		o.MaxEntries = 500000
	}
	country := strings.ToUpper(strings.TrimSpace(o.Country))
	province := strings.ToLower(strings.TrimSpace(o.Province))
	city := strings.ToLower(strings.TrimSpace(o.City))

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	var all []netip.Prefix
	lines, matched, added := 0, 0, 0
	for sc.Scan() {
		lines++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if o.SkipHeader && lines == 1 {
			continue
		}
		f := splitCSV(line)
		if len(f) < 5 {
			continue
		}
		first, err1 := netip.ParseAddr(strings.TrimSpace(f[0]))
		last, err2 := netip.ParseAddr(strings.TrimSpace(f[1]))
		if err1 != nil || err2 != nil {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(f[4]))
		prov := ""
		if len(f) > 6 {
			prov = strings.ToLower(strings.TrimSpace(f[6]))
		}
		ct := ""
		if len(f) > 7 {
			ct = strings.ToLower(strings.TrimSpace(f[7]))
		}
		if country != "" && cc != country {
			continue
		}
		if province != "" && prov != province {
			continue
		}
		if city != "" && ct != city {
			continue
		}
		matched++
		ps, err := netutil.RangeToPrefixes(first, last)
		if err != nil {
			continue
		}
		for _, p := range ps {
			if added >= o.MaxEntries {
				break
			}
			all = append(all, p)
			added++
		}
	}
	if err := sc.Err(); err != nil {
		return nil, matched, lines, err
	}
	if matched == 0 {
		hint := ""
		if province != "" || city != "" {
			hint = "；省/市字段只有 City 库才有，Country 库请改用国家筛选"
		}
		return nil, 0, lines, fmt.Errorf("没有任何行匹配（country=%q province=%q city=%q）%s；请检查 CSV 列顺序与筛选条件",
			o.Country, o.Province, o.City, hint)
	}
	return netutil.Aggregate(all), matched, lines, nil
}

// ASNOptions 控制 ASN 库的筛选。
type ASNOptions struct {
	ASN        int // 自治域号；0 表示不限
	SkipHeader bool
	MaxEntries int
}

// BuildASN 解析 ASN 库（first_ip,last_ip,asn,as_name），返回该 ASN 的全部前缀。
func BuildASN(r io.Reader, o ASNOptions) ([]netip.Prefix, int, int, error) {
	if o.MaxEntries <= 0 {
		o.MaxEntries = 500000
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	var all []netip.Prefix
	lines, matched, added := 0, 0, 0
	for sc.Scan() {
		lines++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if o.SkipHeader && lines == 1 {
			continue
		}
		f := splitCSV(line)
		if len(f) < 3 {
			continue
		}
		first, err1 := netip.ParseAddr(strings.TrimSpace(f[0]))
		last, err2 := netip.ParseAddr(strings.TrimSpace(f[1]))
		if err1 != nil || err2 != nil {
			continue
		}
		raw := strings.TrimSpace(f[2])
		raw = strings.TrimPrefix(strings.ToUpper(raw), "AS")
		asn, err := strconv.Atoi(raw)
		if err != nil {
			continue
		}
		if o.ASN != 0 && asn != o.ASN {
			continue
		}
		matched++
		ps, err := netutil.RangeToPrefixes(first, last)
		if err != nil {
			continue
		}
		for _, p := range ps {
			if added >= o.MaxEntries {
				break
			}
			all = append(all, p)
			added++
		}
	}
	if err := sc.Err(); err != nil {
		return nil, matched, lines, err
	}
	if matched == 0 {
		if o.ASN != 0 {
			return nil, 0, lines, fmt.Errorf("ASN %d 在库里没有任何网段；请确认库是 ASN CSV（列：first_ip,last_ip,asn,as_name）且该 ASN 存在", o.ASN)
		}
		return nil, 0, lines, fmt.Errorf("CSV 里没有可用的 ASN 行；请确认库是 ASN CSV（列：first_ip,last_ip,asn,as_name）")
	}
	return netutil.Aggregate(all), matched, lines, nil
}

// splitCSV 做最小的引号感知拆分（DB-IP 的城市名可能带逗号）。
func splitCSV(line string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"':
			if inQuote && i+1 < len(line) && line[i+1] == '"' {
				cur.WriteByte('"')
				i++
				continue
			}
			inQuote = !inQuote
		case c == ',' && !inQuote:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, cur.String())
	return out
}

// SampleCSV 生成一份合成样本（用于离线自测与 CI，不含真实地理数据）。
// 列顺序与 DB-IP City Lite 一致：first,last,continent_code,continent_name,country_code,country_name,state,city,lat,lon
func SampleCSV() string {
	return strings.Join([]string{
		"1.0.0.0,1.0.0.255,AS,Asia,CN,China,Beijing,Beijing,39.9,116.4",
		"1.0.1.0,1.0.3.255,AS,Asia,CN,China,Fujian,Fuzhou,26.1,119.3",
		"1.0.4.0,1.0.7.255,OC,Oceania,AU,Australia,Victoria,Melbourne,-37.8,145.0",
		"1.0.8.0,1.0.15.255,AS,Asia,CN,China,Beijing,Beijing,39.9,116.4",
		"1.0.16.0,1.0.31.255,AS,Asia,CN,China,Fujian,Fuzhou,26.1,119.3",
		"8.8.8.0,8.8.8.255,NA,North America,US,United States,California,Mountain View,37.4,-122.1",
		"1.1.1.0,1.1.1.255,OC,Oceania,AU,Australia,Queensland,Brisbane,-27.5,153.0",
	}, "\n") + "\n"
}
