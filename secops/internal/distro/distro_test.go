package distro

import "testing"

func TestParseFamilies(t *testing.T) {
	cases := []struct {
		name, text, id, family string
		wantErr                bool
	}{
		{"ubuntu", "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nNAME=\"Ubuntu\"\n", "ubuntu", "debian", false},
		{"debian", "ID=debian\nVERSION_ID=\"12\"\n", "debian", "debian", false},
		{"rocky", "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n", "rocky", "rhel", false},
		{"fedora", "ID=fedora\n", "fedora", "fedora", false},
		{"alpine", "ID=alpine\n", "alpine", "alpine", false},
		{"opensuse", "ID=\"opensuse-leap\"\nID_LIKE=\"suse\"\n", "opensuse-leap", "suse", false},
		{"arch", "ID=arch\n", "arch", "arch", false},
		{"unknown", "ID=plan9\n", "plan9", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, err := Parse(c.text)
			if c.wantErr {
				if err == nil {
					t.Fatalf("应报不支持，实际 family=%q", d.Family)
				}
				return
			}
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if d.ID != c.id || d.Family != c.family {
				t.Fatalf("ID=%q family=%q，期望 %q/%q", d.ID, d.Family, c.id, c.family)
			}
		})
	}
}

func TestFamilyOf(t *testing.T) {
	if got := FamilyOf("unknown-id", "debian ubuntu"); got != "debian" {
		t.Fatalf("ID_LIKE 应回退到 debian，实际 %q", got)
	}
	if got := FamilyOf("plan9", ""); got != "" {
		t.Fatalf("未知发行版应返回空家族，实际 %q", got)
	}
}
