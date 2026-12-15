package geo

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"net/netip"
	"strings"
	"testing"
)

func netipParse(s string) (netip.Prefix, error) { return netip.ParsePrefix(s) }

func makeZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestConvertZip(t *testing.T) {
	const dir = "GeoLite2-Country-CSV_20261201/"
	loc := "geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,is_in_european_union\n" +
		"1814991,en,AS,Asia,CN,China,0\n" +
		"6252001,en,NA,North America,US,\"United States\",0\n"
	blocks := "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider\n" +
		"1.0.0.0/24,1814991,1814991,,0,0\n" +
		"8.8.8.0/24,6252001,6252001,,0,0\n" +
		"203.0.113.0/24,,1814991,,0,0\n"
	z := makeZip(t, map[string]string{
		dir + "GeoLite2-Country-Locations-en.csv": loc,
		dir + "GeoLite2-Country-Blocks-IPv4.csv":  blocks,
	})

	csvBytes, blocksN, date, err := ConvertZip(z, KindCountry)
	if err != nil {
		t.Fatal(err)
	}
	if blocksN != 3 {
		t.Fatalf("应转换 3 个网段，实际 %d", blocksN)
	}
	if date != "20261201" {
		t.Fatalf("构建日期应解析为 20261201，实际 %q", date)
	}

	// 输出的 CSV 必须能被既有 geo.Build 直接吃下
	pref, matched, _, err := Build(strings.NewReader(string(csvBytes)), Options{Country: "CN"})
	if err != nil {
		t.Fatal(err)
	}
	if matched != 2 {
		t.Fatalf("CN 应匹配 2 行，实际 %d", matched)
	}
	if len(pref) != 2 {
		t.Fatalf("CN 应聚合出 2 个前缀，实际 %d: %v", len(pref), pref)
	}

	// 用标准 csv 读一遍，确认列数与表头正确（下游按列位置取 country_code）
	rows, err := csv.NewReader(strings.NewReader(string(csvBytes))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows[0]) != 10 || rows[0][4] != "country_code" {
		t.Fatalf("表头不对: %v", rows[0])
	}
	if rows[1][0] != "1.0.0.0" || rows[1][1] != "1.0.0.255" {
		t.Fatalf("首行网段应为首/末地址，实际 %v", rows[1])
	}
}

func TestConvertZipRejectsGarbage(t *testing.T) {
	if _, _, _, err := ConvertZip([]byte("not a zip"), KindCountry); err == nil {
		t.Fatal("非 zip 应报错")
	}
	z := makeZip(t, map[string]string{"x/readme.txt": "hi"})
	if _, _, _, err := ConvertZip(z, KindCountry); err == nil {
		t.Fatal("缺少 CSV 应报错")
	}
}

func TestConvertZipASN(t *testing.T) {
	const dir = "GeoLite2-ASN-CSV_20261202/"
	blocks := "network,autonomous_system_number,autonomous_system_organization\n" +
		"203.0.113.0/24,4134,\"CHINANET-BACKBONE\"\n" +
		"198.51.100.0/24,64500,\"TEST-AS\"\n"
	z := makeZip(t, map[string]string{dir + "GeoLite2-ASN-Blocks-IPv4.csv": blocks})
	csvBytes, n, date, err := ConvertZip(z, KindASN)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || date != "20261202" {
		t.Fatalf("ASN 转换结果不对：n=%d date=%q", n, date)
	}
	pref, matched, _, err := BuildASN(strings.NewReader(string(csvBytes)), ASNOptions{ASN: 4134})
	if err != nil {
		t.Fatal(err)
	}
	if matched != 1 || len(pref) != 1 || pref[0].String() != "203.0.113.0/24" {
		t.Fatalf("ASN 4134 应解析出 203.0.113.0/24：matched=%d pref=%v", matched, pref)
	}
	// 库里没有的 ASN 必须报错，而不是返回空集合
	if _, _, _, err := BuildASN(strings.NewReader(string(csvBytes)), ASNOptions{ASN: 65001}); err == nil {
		t.Fatal("不存在的 ASN 应报错")
	}
}

func TestConvertZipCity(t *testing.T) {
	const dir = "GeoLite2-City-CSV_20261203/"
	loc := "geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,subdivision_1_name,city_name\n" +
		"1796236,en,AS,Asia,CN,China,Shanghai,Shanghai\n"
	blocks := "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,latitude,longitude\n" +
		"1.0.4.0/24,1796236,1796236,,31.2,121.5\n"
	z := makeZip(t, map[string]string{
		dir + "GeoLite2-City-Locations-en.csv": loc,
		dir + "GeoLite2-City-Blocks-IPv4.csv":  blocks,
	})
	csvBytes, n, _, err := ConvertZip(z, KindCity)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("应转换 1 条，实际 %d", n)
	}
	if _, _, _, err := Build(strings.NewReader(string(csvBytes)), Options{Country: "CN", Province: "Shanghai"}); err != nil {
		t.Fatalf("City 库应能按省/州筛选：%v", err)
	}
	if _, _, _, err := Build(strings.NewReader(string(csvBytes)), Options{Country: "CN", City: "Shanghai"}); err != nil {
		t.Fatalf("City 库应能按市筛选：%v", err)
	}
	// Country 库转换结果没有省/市列，按省筛选必须报错
	countryCSV := "1.0.4.0,1.0.4.255,AS,Asia,CN,China,,,\n"
	if _, _, _, err := Build(strings.NewReader(countryCSV), Options{Country: "CN", Province: "Shanghai"}); err == nil {
		t.Fatal("Country 库按省筛选应报错（明确提示需要 City 库）")
	}
}

func TestInstallAndMeta(t *testing.T) {
	dir := t.TempDir()
	path, err := Install(dir, KindASN, []byte("first_ip,last_ip,asn,as_name\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(path, FileName(KindASN)) {
		t.Fatalf("ASN 库文件名不对：%s", path)
	}
	if err := SaveMeta(dir, Meta{Kind: KindASN, Edition: EditionFor(KindASN), BuildDate: "20261202", Blocks: 7}); err != nil {
		t.Fatal(err)
	}
	m, err := LoadMeta(dir, KindASN)
	if err != nil {
		t.Fatal(err)
	}
	if m.BuildDate != "20261202" || m.Blocks != 7 {
		t.Fatalf("元数据回读不对：%+v", m)
	}
	if _, err := NormalizeKind("bogus"); err == nil {
		t.Fatal("非法库类型应报错")
	}
}

func TestLastAddr(t *testing.T) {
	cases := map[string]string{
		"1.0.0.0/24":     "1.0.0.255",
		"10.0.0.0/8":     "10.255.255.255",
		"0.0.0.0/0":      "255.255.255.255",
		"2606:4700::/32": "2606:4700:ffff:ffff:ffff:ffff:ffff:ffff",
	}
	for in, want := range cases {
		p, err := netipParse(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := lastAddr(p).String(); got != want {
			t.Fatalf("%s 的末地址应为 %s，实际 %s", in, want, got)
		}
	}
}
