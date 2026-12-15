package fw

import "testing"

// TestFirewallState 三态必须能区分"没装"和"装了没开"。
func TestFirewallState(t *testing.T) {
	cases := []struct {
		name             string
		installed, runng bool
		want             string
	}{
		{"未安装", false, false, "missing"},
		{"已安装未运行", true, false, "stopped"},
		{"运行中", true, true, "running"},
	}
	for _, c := range cases {
		got := firewallState(c.installed, c.runng)
		if got.State != c.want {
			t.Errorf("%s: state=%q want %q", c.name, got.State, c.want)
		}
		if got.Installed != c.installed || got.Running != c.runng {
			t.Errorf("%s: 标记不对 %+v", c.name, got)
		}
	}
}

// TestPlanFirewallDisplay 按发行版家族决定展示项，并在非默认防火墙运行时给出冲突提示。
func TestPlanFirewallDisplay(t *testing.T) {
	ufwRun := firewallState(true, true)
	ufwStop := firewallState(true, false)
	ufwMissing := firewallState(false, false)
	fwdRun := firewallState(true, true)
	fwdStop := firewallState(true, false)
	fwdMissing := firewallState(false, false)

	cases := []struct {
		name     string
		family   string
		ufw, fwd FirewallState
		want     string
		wantWarn bool
	}{
		{"debian 显示 ufw（装了 firewalld 没跑也不显示）", "debian", ufwRun, fwdStop, "ufw", false},
		{"debian 上两个都没装", "debian", ufwMissing, fwdMissing, "ufw", false},
		{"rhel 显示 firewalld", "rhel", ufwStop, fwdRun, "firewalld", false},
		{"fedora 显示 firewalld", "fedora", ufwMissing, fwdStop, "firewalld", false},
		{"suse 显示 firewalld", "suse", ufwMissing, fwdMissing, "firewalld", false},
		{"debian 上 firewalld 真在跑 → 冲突提示", "debian", ufwRun, fwdRun, "ufw", true},
		{"rhel 上 ufw 真在跑 → 冲突提示", "rhel", ufwRun, fwdRun, "firewalld", true},
		{"未知家族优先在跑的那个", "", ufwStop, fwdRun, "firewalld", false},
		{"未知家族都没跑时选已安装的", "", ufwStop, fwdMissing, "ufw", false},
		{"未知家族都没装 → 不展示", "", ufwMissing, fwdMissing, "", false},
	}
	for _, c := range cases {
		primary, conflict := planFirewallDisplay(c.family, c.ufw, c.fwd)
		if primary != c.want {
			t.Errorf("%s: primary=%q want %q", c.name, primary, c.want)
		}
		if (conflict != "") != c.wantWarn {
			t.Errorf("%s: conflict=%q wantWarn=%v", c.name, conflict, c.wantWarn)
		}
	}
}
