package geo

// MaxMind GeoLite2（Country）接入。
//
// 为什么不用 .mmdb：读 mmdb 需要额外的第三方库（maxminddb-golang），与本项目
// "无 cgo、尽量少依赖"的约束冲突。MaxMind 同时提供 CSV 包，用标准库 zip+csv 就能解，
// 解完转成我们自己的 CSV 列序（first_ip,last_ip,...,country_code,...），
// 下游 geo.Build 一行都不用改。
//
// 许可：GeoLite2 需要免费账号 + License Key；使用与再分发受 MaxMind EULA 约束，
// 产品界面与文档必须署名 "GeoLite2 data created by MaxMind, available from https://www.maxmind.com"。

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Attribution 是许可要求的署名文案。
const Attribution = "GeoLite2 data created by MaxMind, available from https://www.maxmind.com"

// RegisterURL 是免费注册入口（用户自己注册，我们不代持账号）。
const RegisterURL = "https://www.maxmind.com/en/geolite2/signup"

// LicenseURL 是拿到 key 之后的页面。
const LicenseURL = "https://www.maxmind.com/en/accounts/current/license-key"

// Account 是用户自己回填的凭据。AccountID 可留空（走旧版仅 license_key 的下载口）。
type Account struct {
	AccountID  string `json:"account_id,omitempty"`
	LicenseKey string `json:"license_key,omitempty"`
}

// Download 取 GeoLite2-Country 的 CSV 压缩包。
// 新版走 basic auth（AccountID:LicenseKey）+ 永久链接，旧版走 license_key 查询参数；
// 两者都会被重定向到 MaxMind 的 R2 存储，所以必须允许跟随跳转（默认就跟随）。
func Download(ctx context.Context, a Account, edition string) ([]byte, error) {
	if edition == "" {
		edition = "GeoLite2-Country-CSV"
	}
	var url string
	if a.AccountID != "" {
		url = fmt.Sprintf("https://download.maxmind.com/geoip/databases/%s/download?suffix=zip", edition)
	} else {
		// 旧口子：只要 license_key，无需 AccountID，少一步复制
		url = fmt.Sprintf("https://download.maxmind.com/app/geoip_download?edition_id=%s&license_key=%s&suffix=zip",
			edition, a.LicenseKey)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "secops/0.1 (+https://example.invalid/secops)")
	if a.AccountID != "" {
		req.SetBasicAuth(a.AccountID, a.LicenseKey)
	}
	client := &http.Client{Timeout: 180 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连接 MaxMind 失败（网络/DNS/代理不通）：%w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, fmt.Errorf("MaxMind 返回 %d：Account ID 或许可证密钥不对（也可能该 key 已停用）", resp.StatusCode)
	case http.StatusNotFound:
		return nil, fmt.Errorf("MaxMind 返回 404：edition %q 不可下载（免费账号通常只有 GeoLite2-*-CSV）", edition)
	case http.StatusTooManyRequests:
		return nil, fmt.Errorf("MaxMind 返回 429：下载次数用尽或请求过快（免费账号有每日次数限制），请明天再试")
	default:
		snippet := readSnippet(resp.Body, 300)
		if snippet != "" {
			return nil, fmt.Errorf("MaxMind 返回 HTTP %d：%s", resp.StatusCode, snippet)
		}
		return nil, fmt.Errorf("MaxMind 返回 HTTP %d", resp.StatusCode)
	}
	// 压缩包约几 MB；给 200MiB 上限，防止对方异常时把磁盘写满
	const maxZip = 200 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxZip+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxZip {
		return nil, fmt.Errorf("下载内容超过 %d MiB，已中止", maxZip>>20)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("MaxMind 返回空响应")
	}
	return b, nil
}

// ConvertZip 把官方 CSV 包转成我们自己的列序。
// kind 决定列结构：country/city 是十列（含国家与省/市），asn 是四列（含自治域号）。
// 返回 CSV 内容、写入的网段条数、数据构建日期（取自包内目录名的 YYYYMMDD）。
func ConvertZip(zipBytes []byte, kind string) ([]byte, int, string, error) {
	k, err := NormalizeKind(kind)
	if err != nil {
		return nil, 0, "", err
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, 0, "", fmt.Errorf("不是合法的 zip: %w", err)
	}
	var locName, v4Name, v6Name, buildDate string
	for _, f := range zr.File {
		base := filepath.Base(f.Name)
		switch {
		case strings.HasSuffix(base, "-Locations-en.csv"):
			locName = f.Name
		case strings.HasSuffix(base, "-Blocks-IPv4.csv"):
			v4Name = f.Name
		case strings.HasSuffix(base, "-Blocks-IPv6.csv"):
			v6Name = f.Name
		}
		// 目录名形如 GeoLite2-Country-CSV_20261201/xxx.csv，取第一段目录再取下划线后缀
		if i := strings.IndexByte(f.Name, '/'); i > 0 {
			top := f.Name[:i]
			if j := strings.LastIndexByte(top, '_'); j > 0 {
				if d := top[j+1:]; len(d) == 8 {
					if _, err := time.Parse("20060102", d); err == nil {
						buildDate = d
					}
				}
			}
		}
	}
	if v4Name == "" && v6Name == "" {
		return nil, 0, "", fmt.Errorf("压缩包里没找到 Blocks-IPv4/IPv6.csv，可能不是 %s", EditionFor(k))
	}
	if k == KindASN {
		return convertASNBlocks(zr, v4Name, v6Name, buildDate)
	}
	if locName == "" {
		return nil, 0, "", fmt.Errorf("压缩包里没找到 Locations-en.csv，可能不是 %s", EditionFor(k))
	}

	// geoname_id → 地点信息；City 库才有省/市字段，Country 库里它们恒为空。
	type place struct {
		cc, name, continentCode, continentName, province, city string
	}
	places := map[string]place{}
	lb, err := readZipFile(zr, locName)
	if err != nil {
		return nil, 0, "", err
	}
	lr := csv.NewReader(bytes.NewReader(lb))
	lr.FieldsPerRecord = -1
	rows, err := lr.ReadAll()
	if err != nil && len(rows) == 0 {
		return nil, 0, "", fmt.Errorf("解析 Locations-en.csv 失败: %w", err)
	}
	idx := map[string]int{}
	for i, h := range rows[0] {
		idx[strings.TrimSpace(h)] = i
	}
	get := func(r []string, k string) string {
		i, ok := idx[k]
		if !ok || i >= len(r) {
			return ""
		}
		return strings.TrimSpace(r[i])
	}
	for _, r := range rows[1:] {
		id := get(r, "geoname_id")
		if id == "" {
			continue
		}
		p := place{
			cc: get(r, "country_iso_code"), name: get(r, "country_name"),
			continentCode: get(r, "continent_code"), continentName: get(r, "continent_name"),
		}
		if k == KindCity {
			p.province = get(r, "subdivision_1_name")
			p.city = get(r, "city_name")
		}
		places[id] = p
	}
	if len(places) == 0 {
		return nil, 0, "", fmt.Errorf("Locations-en.csv 里没有地点记录")
	}

	var out bytes.Buffer
	w := csv.NewWriter(&out)
	w.Write([]string{"first_ip", "last_ip", "continent_code", "continent_name", "country_code", "country_name", "state_prov", "city_name", "lat", "lon"})
	written := 0
	for _, name := range []string{v4Name, v6Name} {
		if name == "" {
			continue
		}
		bb, err := readZipFile(zr, name)
		if err != nil {
			return nil, 0, "", err
		}
		br := csv.NewReader(bytes.NewReader(bb))
		br.FieldsPerRecord = -1
		brows, err := br.ReadAll()
		if err != nil && len(brows) == 0 {
			return nil, 0, "", fmt.Errorf("解析 %s 失败: %w", filepath.Base(name), err)
		}
		if len(brows) == 0 {
			continue
		}
		bidx := map[string]int{}
		for i, h := range brows[0] {
			bidx[strings.TrimSpace(h)] = i
		}
		bget := func(r []string, k string) string {
			i, ok := bidx[k]
			if !ok || i >= len(r) {
				return ""
			}
			return strings.TrimSpace(r[i])
		}
		for _, r := range brows[1:] {
			p, err := netip.ParsePrefix(bget(r, "network"))
			if err != nil {
				continue
			}
			// 优先 represented_country（如军事基地/海外领地），没有再用 geoname_id，
			// 最后退到注册国——官方文档也是这个顺序。
			var c place
			for _, key := range []string{"represented_country_geoname_id", "geoname_id", "registered_country_geoname_id"} {
				if id := bget(r, key); id != "" && id != "0" {
					if got, ok := places[id]; ok && got.cc != "" {
						c = got
						break
					}
				}
			}
			if c.cc == "" {
				continue
			}
			first := p.Masked().Addr()
			last := lastAddr(p)
			lat, lon := "", ""
			if k == KindCity {
				lat, lon = bget(r, "latitude"), bget(r, "longitude")
			}
			w.Write([]string{first.String(), last.String(), c.continentCode, c.continentName, c.cc, c.name,
				c.province, c.city, lat, lon})
			written++
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, 0, "", err
	}
	if written == 0 {
		return nil, 0, "", fmt.Errorf("解析出 0 条网段，包结构与预期不符")
	}
	return out.Bytes(), written, buildDate, nil
}

// readSnippet 取错误响应体的一小段，便于在界面给出可操作提示（不用于成功路径）。
func readSnippet(r io.Reader, max int) string {
	b, _ := io.ReadAll(io.LimitReader(r, int64(max)))
	s := strings.TrimSpace(string(b))
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > max {
		s = s[:max]
	}
	return s
}

func readZipFile(zr *zip.Reader, name string) ([]byte, error) {
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(io.LimitReader(rc, 512<<20))
	}
	return nil, fmt.Errorf("zip 内缺少 %s", name)
}

// lastAddr 求一个前缀的最后一个地址（前缀长度 0 时也能正确算出）。
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	bits := a.BitLen()
	n := p.Bits()
	if a.Is4() {
		v := a.As4()
		u := uint32(v[0])<<24 | uint32(v[1])<<16 | uint32(v[2])<<8 | uint32(v[3])
		if n < 32 {
			u |= (1 << (32 - n)) - 1
		}
		return netip.AddrFrom4([4]byte{byte(u >> 24), byte(u >> 16), byte(u >> 8), byte(u)})
	}
	_ = bits
	v := a.As16()
	var u [16]byte
	copy(u[:], v[:])
	if n < 128 {
		host := 128 - n
		for i := 0; i < host; i++ {
			u[15-i/8] |= 1 << (i % 8)
		}
	}
	return netip.AddrFrom16(u)
}

// convertASNBlocks 处理 GeoLite2-ASN-CSV：没有 Locations 文件，每行自带自治域号。
func convertASNBlocks(zr *zip.Reader, v4Name, v6Name, buildDate string) ([]byte, int, string, error) {
	var out bytes.Buffer
	w := csv.NewWriter(&out)
	w.Write([]string{"first_ip", "last_ip", "asn", "as_name"})
	written := 0
	for _, name := range []string{v4Name, v6Name} {
		if name == "" {
			continue
		}
		bb, err := readZipFile(zr, name)
		if err != nil {
			return nil, 0, "", err
		}
		br := csv.NewReader(bytes.NewReader(bb))
		br.FieldsPerRecord = -1
		brows, err := br.ReadAll()
		if err != nil && len(brows) == 0 {
			return nil, 0, "", fmt.Errorf("解析 %s 失败: %w", filepath.Base(name), err)
		}
		if len(brows) == 0 {
			continue
		}
		bidx := map[string]int{}
		for i, h := range brows[0] {
			bidx[strings.TrimSpace(h)] = i
		}
		bget := func(r []string, key string) string {
			i, ok := bidx[key]
			if !ok || i >= len(r) {
				return ""
			}
			return strings.TrimSpace(r[i])
		}
		for _, r := range brows[1:] {
			p, err := netip.ParsePrefix(bget(r, "network"))
			if err != nil {
				continue
			}
			asn := bget(r, "autonomous_system_number")
			if asn == "" || asn == "0" {
				continue
			}
			first := p.Masked().Addr()
			last := lastAddr(p)
			w.Write([]string{first.String(), last.String(), asn, bget(r, "autonomous_system_organization")})
			written++
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, 0, "", err
	}
	if written == 0 {
		return nil, 0, "", fmt.Errorf("ASN 包解析出 0 条网段，包结构与预期不符")
	}
	return out.Bytes(), written, buildDate, nil
}

// InstallCSV 保留旧调用：等价于安装 country 库。
func InstallCSV(dir string, data []byte) (string, error) {
	return Install(dir, KindCountry, data)
}

// SortedCountries 只是给界面回显用：把库里的国家代码排好序。
func SortedCountries(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
