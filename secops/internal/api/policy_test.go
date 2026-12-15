package api

import (
	"encoding/json"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"

	"secops/internal/audit"
	"secops/internal/policy"
)

func TestPolicyViewAndSaveOnly(t *testing.T) {
	s := newSettingsTestServer(t)

	rec := getJSON(t, s.handlePolicy, "/api/v1/fw/policy")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET policy 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var v policyView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.Exists {
		t.Fatal("初始不应存在策略文件")
	}
	if v.ConfirmSeconds != s.Cfg.Guard.ConfirmSeconds {
		t.Fatalf("确认窗口应回显 %d，实际 %d", s.Cfg.Guard.ConfirmSeconds, v.ConfirmSeconds)
	}

	body := `{"apply":false,"policy":{
		"_comment":"人写的注释",
		"allow":["203.0.113.7"],
		"manual_deny":["198.51.100.0/24"],
		"geo":[],"geo_mode":"deny-only","allow_only":false,
		"allow_ports":[{"port":22}],
		"deny_ports":[{"port":6379}],
		"docker":{"enabled":false,"ifaces":[]}
	}}`
	rec = postJSON(t, s.handlePolicy, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("保存策略应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	p := policy.BasePolicyPath(s.Paths.PolicyDir)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "_comment") {
		t.Fatalf("结构化保存不应丢掉未知键/注释: %s", b)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("策略文件权限应为 0600，实际 %o", perm)
		}
	}
	if n, err := audit.Verify(s.Paths.AuditPath); err != nil || n == 0 {
		t.Fatalf("保存策略应写审计，n=%d err=%v", n, err)
	}
}

func TestPolicyViewSurvivesInvalidJSON(t *testing.T) {
	s := newSettingsTestServer(t)
	p := policy.BasePolicyPath(s.Paths.PolicyDir)
	if err := os.MkdirAll(s.Paths.PolicyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("{not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := getJSON(t, s.handlePolicy, "/api/v1/fw/policy")
	if rec.Code != http.StatusOK {
		t.Fatalf("坏策略文件也应 200 让用户修，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var v policyView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("响应必须可解析: %v: %s", err, rec.Body.String())
	}
	if v.Base != "{not json\n" || v.CompileError == "" {
		t.Fatalf("应回传原文并给出编译错误，base=%q err=%q", v.Base, v.CompileError)
	}
}

func TestPolicyMigratesLegacyConflictAndWrongTable(t *testing.T) {
	s := newSettingsTestServer(t)
	// 迁移后 allow/manual_deny 变成条目；重叠时白名单赢（accept -200 先于 drop -100），
	// 不再返回 409，但必须在 warnings 里讲清楚谁赢。
	blocking := `{"policy":{"allow":["10.1.2.3/32"],"manual_deny":["10.0.0.0/8"]},"apply":false}`
	rec := postJSON(t, s.handlePolicy, blocking)
	if rec.Code != http.StatusOK {
		t.Fatalf("迁移后重叠应保存成功并给出提示，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var res struct {
		Warnings []string `json:"warnings"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	joined := strings.Join(res.Warnings, "；")
	if !strings.Contains(joined, "白名单优先") {
		t.Fatalf("应解释白名单优先，实际 %v", res.Warnings)
	}
	// 写盘后旧字段清空、只留条目
	v := s.buildPolicyView()
	if len(v.BaseSpec.Allow) != 0 || len(v.BaseSpec.ManualDeny) != 0 {
		t.Fatalf("迁移后旧字段应清空: allow=%v deny=%v", v.BaseSpec.Allow, v.BaseSpec.ManualDeny)
	}
	if len(v.BaseSpec.AllowEntries) != 1 || len(v.BaseSpec.DenyEntries) != 1 {
		t.Fatalf("迁移后应各有一条条目: %+v", v.BaseSpec)
	}
	// 删掉迁移来的禁止条目后，编译结果里就不应再有 geo4 元素（不是只看接口返回 ok）
	if rec := postJSON(t, s.handlePolicyEntries, `{"list":"deny","remove":["10.0.0.0/8"],"apply":false}`); rec.Code != http.StatusOK {
		t.Fatalf("移除迁移条目应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	v = s.buildPolicyView()
	if v.Counts["geo4"] != 0 || len(v.BaseSpec.DenyEntries) != 0 {
		t.Fatalf("删除后禁止条目与 geo4 都应清零: counts=%v deny=%+v", v.Counts, v.BaseSpec.DenyEntries)
	}

	wrong := `{"policy":{"table":"other","allow":[]},"apply":false}`
	if rec := postJSON(t, s.handlePolicy, wrong); rec.Code != http.StatusBadRequest {
		t.Fatalf("Web 不允许改表名，应 400，实际 %d: %s", rec.Code, rec.Body.String())
	}
}

func TestPolicyEntriesAddRemoveAndValidate(t *testing.T) {
	s := newSettingsTestServer(t)

	rec := postJSON(t, s.handlePolicyEntries, `{"list":"allow","add":["203.0.113.7","2001:db8::7"],"apply":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("添加白名单应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var res map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res["applied"] != false {
		t.Fatalf("apply=false 应只保存，响应 %v", res)
	}
	v := s.buildPolicyView()
	if len(v.BaseSpec.Allow) != 0 {
		t.Fatalf("旧 allow 不应再写入: %v", v.BaseSpec.Allow)
	}
	if len(v.BaseSpec.AllowEntries) != 2 || len(v.BaseSpec.AllowEntries[0].CIDRs) != 1 ||
		v.BaseSpec.AllowEntries[0].CIDRs[0] != "203.0.113.7/32" {
		t.Fatalf("白名单应被规范化为条目: %+v", v.BaseSpec.AllowEntries)
	}

	if rec := postJSON(t, s.handlePolicyEntries, `{"list":"allow","add":["10.0.0.0/33"],"apply":false}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 CIDR 应 400，实际 %d", rec.Code)
	}
	if rec := postJSON(t, s.handlePolicyEntries, `{"list":"allow","add":["203.0.113.7/32"],"apply":false}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("重复添加应 400，实际 %d", rec.Code)
	}
	if rec := postJSON(t, s.handlePolicyEntries, `{"list":"allow","remove":["203.0.113.7"],"apply":false}`); rec.Code != http.StatusOK {
		t.Fatalf("移除应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	v = s.buildPolicyView()
	if len(v.BaseSpec.AllowEntries) != 1 || v.BaseSpec.AllowEntries[0].CIDRs[0] != "2001:db8::7/128" {
		t.Fatalf("移除结果不对: %+v", v.BaseSpec.AllowEntries)
	}
}

func TestPolicyPortsRemoveIsExact(t *testing.T) {
	s := newSettingsTestServer(t)
	for _, cidr := range []string{"203.0.113.7", "203.0.113.8"} {
		body := `{"kind":"allow_ports","add":[{"port":22,"proto":"tcp","cidrs":["` + cidr + `"]}],"apply":false}`
		if rec := postJSON(t, s.handlePolicyPorts, body); rec.Code != http.StatusOK {
			t.Fatalf("添加 %s 应 200，实际 %d: %s", cidr, rec.Code, rec.Body.String())
		}
	}
	rec := postJSON(t, s.handlePolicyPorts, `{"kind":"allow_ports","remove":[{"port":22,"cidrs":["203.0.113.7"]}],"apply":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("移除单个来源应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	v := s.buildPolicyView()
	if len(v.BaseSpec.AllowPorts) != 1 || len(v.BaseSpec.AllowPorts[0].CIDRs) != 1 || v.BaseSpec.AllowPorts[0].CIDRs[0] != "203.0.113.8/32" {
		t.Fatalf("只应移除指定来源，实际 %+v", v.BaseSpec.AllowPorts)
	}
}

func TestPolicyPortsAddRemoveAndValidate(t *testing.T) {
	s := newSettingsTestServer(t)

	rec := postJSON(t, s.handlePolicyPorts, `{"kind":"allow_ports","add":[{"port":22,"proto":"TCP","cidrs":["203.0.113.7/32"],"note":"ssh"}],"apply":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("添加端口白名单应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	v := s.buildPolicyView()
	if len(v.BaseSpec.AllowPorts) != 1 || v.BaseSpec.AllowPorts[0].Port != 22 || v.BaseSpec.AllowPorts[0].Proto != "tcp" {
		t.Fatalf("端口规则未正确落盘: %+v", v.BaseSpec.AllowPorts)
	}
	if rec := postJSON(t, s.handlePolicyPorts, `{"kind":"allow_ports","add":[{"port":22,"proto":"tcp","cidrs":["203.0.113.7"]}],"apply":false}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("重复端口规则应 400，实际 %d", rec.Code)
	}
	if rec := postJSON(t, s.handlePolicyPorts, `{"kind":"deny_ports","add":[{"port":70000}],"apply":false}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("越界端口应 400，实际 %d", rec.Code)
	}
	rec = postJSON(t, s.handlePolicyPorts, `{"kind":"allow_ports","remove":[{"port":22,"cidrs":["203.0.113.7"]}],"apply":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("移除端口规则应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	v = s.buildPolicyView()
	if len(v.BaseSpec.AllowPorts) != 0 {
		t.Fatalf("端口规则应已移除: %+v", v.BaseSpec.AllowPorts)
	}
}
