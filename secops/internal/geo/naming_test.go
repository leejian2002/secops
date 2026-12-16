package geo

import "testing"

func TestSlugRules(t *testing.T) {
	cases := map[string]string{
		"Jiangsu":           "jiangsu",
		"  Inner Mongolia ": "inner-mongolia",
		"São Paulo":         "s-o-paulo",
		"GuangDong":         "guangdong",
		"a_b.c":             "a-b-c",
	}
	for in, want := range cases {
		if got := Slug(in); got != want {
			t.Fatalf("Slug(%q)=%q，期望 %q", in, got, want)
		}
	}
}

func TestCollectionKeyAndLabel(t *testing.T) {
	cases := []struct {
		country, province, city string
		key, label              string
		wantErr                 bool
	}{
		{"CN", "", "", "cn", "CN", false},
		{"CN", "Jiangsu", "", "cn-jiangsu", "CN · Jiangsu", false},
		{"CN", "Jiangsu", "Nanjing", "cn-jiangsu-nanjing", "CN · Jiangsu · Nanjing", false},
		{"CN", "Beijing", "", "cn-beijing", "CN · Beijing", false},
		{"CN", "Guangdong", "Shenzhen", "cn-guangdong-shenzhen", "CN · Guangdong · Shenzhen", false},
		{"CN", "", "Nanjing", "", "", true},
		{"C", "", "", "", "", true},
	}
	for _, c := range cases {
		key, err := CollectionKey(c.country, c.province, c.city)
		if c.wantErr {
			if err == nil {
				t.Fatalf("%+v 应报错，实际 key=%q", c, key)
			}
			continue
		}
		if err != nil || key != c.key {
			t.Fatalf("%+v 期望 key=%q，实际 %q err=%v", c, c.key, key, err)
		}
		if got := CollectionLabel(c.country, c.province, c.city); got != c.label {
			t.Fatalf("%+v 期望 label=%q，实际 %q", c, c.label, got)
		}
	}
}

func TestValidCollectionRef(t *testing.T) {
	ok := []string{"cn", "cn-jiangsu", "cn-jiangsu-nanjing", "cn-inner-mongolia"}
	bad := []string{"", "c", "c1", "cn-", "cn--x", "cn-Jiangsu", "cn_jiangsu", "cn-jiangsu-"}
	for _, r := range ok {
		if !ValidCollectionRef(r) {
			t.Fatalf("%q 应合法", r)
		}
	}
	for _, r := range bad {
		if ValidCollectionRef(r) {
			t.Fatalf("%q 应非法", r)
		}
	}
	if NormalizeCollectionRef("cn-jiangsu") != "CN-jiangsu" {
		t.Fatalf("规范化应保留首段大写、其余小写")
	}
}
