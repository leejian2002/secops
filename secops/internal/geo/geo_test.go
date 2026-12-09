package geo

import (
	"strings"
	"testing"
)

const sample = `first_ip,last_ip,continent_code,continent_name,country_code,country_name,state_prov,city_name,lat,lon
1.0.0.0,1.0.0.255,AS,Asia,CN,China,Beijing,Beijing,39.9,116.4
1.0.1.0,1.0.1.255,AS,Asia,CN,China,Fujian,Fuzhou,26.1,119.3
1.0.4.0,1.0.7.255,OC,Oceania,AU,Australia,Victoria,Melbourne,-37.8,145.0
`

func TestBuildFiltersCountry(t *testing.T) {
	pref, matched, total, err := Build(strings.NewReader(sample), Options{Country: "CN", SkipHeader: true})
	if err != nil {
		t.Fatal(err)
	}
	if matched != 2 {
		t.Fatalf("匹配行数=%d，期望 2", matched)
	}
	if total != 4 {
		t.Fatalf("总行数=%d，期望 4（含表头）", total)
	}
	if len(pref) != 1 || pref[0].String() != "1.0.0.0/23" {
		t.Fatalf("相邻两个 /24 应聚合为 1.0.0.0/23，实际 %v", pref)
	}
}

func TestBuildFiltersProvince(t *testing.T) {
	pref, matched, _, err := Build(strings.NewReader(sample), Options{Country: "CN", Province: "fujian", SkipHeader: true})
	if err != nil {
		t.Fatal(err)
	}
	if matched != 1 || len(pref) != 1 || pref[0].String() != "1.0.1.0/24" {
		t.Fatalf("省级筛选结果错误: matched=%d pref=%v", matched, pref)
	}
}

func TestBuildNoMatchIsError(t *testing.T) {
	if _, _, _, err := Build(strings.NewReader(sample), Options{Country: "ZZ", SkipHeader: true}); err == nil {
		t.Fatal("无匹配行必须报错，否则会静默生成空集合")
	}
}

func TestBuildWideRangeGetsSanityCheck(t *testing.T) {
	// 单个 /8 级区间的极端行：应能被切成合法前缀而不越界
	row := "first_ip,last_ip,continent_code,continent_name,country_code,country_name,state_prov,city_name,lat,lon\n2.0.0.0,2.255.255.255,AS,Asia,CN,China,Beijing,Beijing,1,1\n"
	pref, _, _, err := Build(strings.NewReader(row), Options{Country: "CN", SkipHeader: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(pref) != 1 || pref[0].String() != "2.0.0.0/8" {
		t.Fatalf("宽区间的切分结果异常: %v", pref)
	}
}

func TestSampleCSVIsParsable(t *testing.T) {
	pref, matched, _, err := Build(strings.NewReader(SampleCSV()), Options{Country: "CN", SkipHeader: true})
	if err != nil {
		t.Fatal(err)
	}
	if matched == 0 || len(pref) == 0 {
		t.Fatal("内置合成样本不可用，离线自测链路会断")
	}
}
