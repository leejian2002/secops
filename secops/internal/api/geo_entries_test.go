package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"secops/internal/policy"
	"secops/internal/store"
)

func TestGeoBuildASNFromLocalCSV(t *testing.T) {
	s := newSettingsTestServer(t)
	csvPath := filepath.Join(t.TempDir(), "asn.csv")
	body := "first_ip,last_ip,asn,as_name\n203.0.113.0,203.0.113.255,4134,CHINANET\n"
	if err := os.WriteFile(csvPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	req, _ := json.Marshal(map[string]any{"kind": "asn", "csv_path": csvPath, "asns": []int{4134}})
	rec := postJSON(t, s.handleGeoBuild, string(req))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("启动 ASN 构建应 202，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Job jobState `json:"job"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	job := waitJob(t, s.handleGeoBuildStatus, resp.Job.ID)
	if job.Status != jobDone {
		t.Fatalf("ASN 构建应成功，实际 %s: %s", job.Status, job.Error)
	}
	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	g, ok := st.Geo["asn:4134"]
	if !ok || len(g.Entries) != 1 || g.Entries[0] != "203.0.113.0/24" {
		t.Fatalf("state.Geo[asn:4134] 应为 203.0.113.0/24：%+v", st.Geo)
	}
}

func TestPolicySourceEntriesAPI(t *testing.T) {
	s := newSettingsTestServer(t)
	body := `{"list":"deny_entries","add_entries":[{"cidrs":["198.51.100.0/24"],"note":"测试"}],"apply":false}`
	rec := postJSON(t, s.handlePolicyEntries, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("添加条目应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	raw, err := os.ReadFile(policy.BasePolicyPath(s.Paths.PolicyDir))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		DenyEntries []struct {
			CIDRs []string `json:"cidrs"`
			Note  string   `json:"note"`
		} `json:"deny_entries"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.DenyEntries) != 1 || doc.DenyEntries[0].CIDRs[0] != "198.51.100.0/24" {
		t.Fatalf("fw.json 未写入条目：%s", raw)
	}

	// 空条目必须拒绝：否则会静默地什么都不封
	bad := postJSON(t, s.handlePolicyEntries, `{"list":"allow_entries","add_entries":[{}],"apply":false}`)
	if bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), "没有任何来源条件") {
		t.Fatalf("空条目应 400 并说明原因，实际 %d: %s", bad.Code, bad.Body.String())
	}
}
