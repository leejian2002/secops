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

	csvBytes, blocksN, date, err := ConvertZip(z)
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
	if _, _, _, err := ConvertZip([]byte("not a zip")); err == nil {
		t.Fatal("非 zip 应报错")
	}
	z := makeZip(t, map[string]string{"x/readme.txt": "hi"})
	if _, _, _, err := ConvertZip(z); err == nil {
		t.Fatal("缺少 CSV 应报错")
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
