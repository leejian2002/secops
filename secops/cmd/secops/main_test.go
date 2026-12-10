package main

import (
	"flag"
	"testing"
)

func TestTakeFlagAndPositional(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantID  string
		wantErr bool
		check   func(t *testing.T, fs *flag.FlagSet)
	}{
		{
			name:   "flag after id",
			args:   []string{"20261210T071321Z-275a021b", "--force"},
			wantID: "20261210T071321Z-275a021b",
			check: func(t *testing.T, fs *flag.FlagSet) {
				if fs.Lookup("force").Value.String() != "true" {
					t.Fatal("--force 写在 id 后面也必须生效")
				}
			},
		},
		{
			name:   "global flags mixed",
			args:   []string{"--config", "/tmp/x.json", "id-1", "--force", "--root", "/tmp/root"},
			wantID: "id-1",
			check: func(t *testing.T, fs *flag.FlagSet) {
				if got := fs.Lookup("config").Value.String(); got != "/tmp/x.json" {
					t.Fatalf("config=%q", got)
				}
				if got := fs.Lookup("root").Value.String(); got != "/tmp/root" {
					t.Fatalf("root=%q", got)
				}
				if fs.Lookup("force").Value.String() != "true" {
					t.Fatal("--force 未生效")
				}
			},
		},
		{
			name:   "inline flag value",
			args:   []string{"-config=/tmp/y.json", "id-2"},
			wantID: "id-2",
			check: func(t *testing.T, fs *flag.FlagSet) {
				if got := fs.Lookup("config").Value.String(); got != "/tmp/y.json" {
					t.Fatalf("config=%q", got)
				}
			},
		},
		{name: "missing id", args: []string{"--force"}, wantErr: true},
		{name: "extra positional", args: []string{"a", "b"}, wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			fs.String("config", "/etc/secops/config.json", "")
			fs.String("root", "", "")
			fs.Bool("force", false, "")
			id, rest, err := takeFlagAndPositional(fs, c.args)
			if c.wantErr {
				if err == nil {
					t.Fatalf("期望报错，实际 id=%q rest=%v", id, rest)
				}
				return
			}
			if err != nil {
				t.Fatalf("不应报错: %v", err)
			}
			if id != c.wantID {
				t.Fatalf("id=%q want %q", id, c.wantID)
			}
			if err := fs.Parse(rest); err != nil {
				t.Fatalf("flag 解析失败: %v", err)
			}
			if c.check != nil {
				c.check(t, fs)
			}
		})
	}
}
