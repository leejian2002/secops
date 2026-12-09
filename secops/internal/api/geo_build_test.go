package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"secops/internal/geo"
	"secops/internal/store"
)

func TestGeoBuildFromLocalCSV(t *testing.T) {
	s := newSettingsTestServer(t)
	csvPath := filepath.Join(t.TempDir(), "sample.csv")
	if err := os.WriteFile(csvPath, []byte(geo.SampleCSV()), 0o600); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"csv_path": csvPath, "countries": []string{"CN"}})
	rec := postJSON(t, s.handleGeoBuild, string(body))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("启动构建应 202，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Job jobState `json:"job"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	job := waitJob(t, s.handleGeoBuildStatus, resp.Job.ID)
	if job.Status != jobDone {
		t.Fatalf("构建应成功，实际 %s: %s", job.Status, job.Error)
	}
	st, err := store.Load(s.Paths.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	g, ok := st.Geo["cn"]
	if !ok || len(g.Entries) == 0 {
		t.Fatalf("state.Geo[cn] 应有条目: %+v", st.Geo)
	}
}

func TestGeoBuildValidation(t *testing.T) {
	s := newSettingsTestServer(t)
	csvPath := filepath.Join(t.TempDir(), "sample.csv")
	if err := os.WriteFile(csvPath, []byte(geo.SampleCSV()), 0o600); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]any{"csv_path": csvPath, "countries": []string{"CHN"}})
	if rec := postJSON(t, s.handleGeoBuild, string(body)); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法国家代码应 400，实际 %d", rec.Code)
	}
	body, _ = json.Marshal(map[string]any{"csv_path": filepath.Join(t.TempDir(), "missing.csv"), "countries": []string{"CN"}})
	if rec := postJSON(t, s.handleGeoBuild, string(body)); rec.Code != http.StatusBadRequest {
		t.Fatalf("不存在的 CSV 应 400，实际 %d", rec.Code)
	}
	body, _ = json.Marshal(map[string]any{"csv_path": csvPath})
	if rec := postJSON(t, s.handleGeoBuild, string(body)); rec.Code != http.StatusBadRequest {
		t.Fatalf("未指定国家应 400，实际 %d", rec.Code)
	}
}
