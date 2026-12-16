package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"antifox/db"
)

// failScopeInsertsFor makes every task_scope insert for domain fail, so tests
// can prove that a scope bootstrap failure is reported instead of swallowed.
func failScopeInsertsFor(t *testing.T, pg *db.DB, name, domain string) {
	t.Helper()
	fn := "antifox_test_fail_scope_" + name
	if _, err := pg.Exec(`CREATE OR REPLACE FUNCTION ` + fn + `() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'injected task_scope failure'; END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`CREATE TRIGGER ` + fn + ` BEFORE INSERT ON task_scope FOR EACH ROW
WHEN (NEW.domain = '` + domain + `') EXECUTE FUNCTION ` + fn + `()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DROP TRIGGER IF EXISTS ` + fn + ` ON task_scope`)
		_, _ = pg.Exec(`DROP FUNCTION IF EXISTS ` + fn + `()`)
	})
}

func importAssets(t *testing.T, s *Server, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/assets", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	s.insertAssets(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode import response %q: %v", rec.Body, err)
	}
	return rec.Code, out
}

func importTestTask(t *testing.T, m *Manager, name string) int64 {
	t.Helper()
	task, err := m.CreateTask(name, name, "import scope", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := taskNumericID(t, task.ID)
	t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	return id
}

func importedIDs(t *testing.T, out map[string]any) []int64 {
	t.Helper()
	results, _ := out["results"].([]any)
	ids := make([]int64, 0, len(results))
	for _, r := range results {
		ids = append(ids, int64(r.(map[string]any)["id"].(float64)))
	}
	return ids
}

func TestAssetImportKeepsTaskScopeOnEmptyLedger(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	taskID := importTestTask(t, m, "import empty ledger")
	defer m.pg.Exec(`DELETE FROM assets WHERE domain IN ('imported.import-scope.example','agent.import-scope.example') OR ip='198.51.100.90'`)
	s := &Server{m: m}
	code, out := importAssets(t, s, `{"task_id":`+jsonInt(taskID)+`,"assets":[
		{"type":"subdomain","domain":"imported.import-scope.example"},
		{"type":"ip","ip":"198.51.100.90"}]}`)
	if code != http.StatusOK || len(importedIDs(t, out)) != 2 {
		t.Fatalf("import status=%d body=%v", code, out)
	}
	ids := importedIDs(t, out)
	// The agent's first explicit target used to replace the task_ids linkage.
	if err := m.pg.Assets().AddAutoScope(taskID, "subdomain", "agent.import-scope.example", "", ""); err != nil {
		t.Fatal(err)
	}
	inScope, err := m.pg.Assets().GetByIDsInScope(taskID, ids)
	if err != nil || len(inScope) != 2 {
		t.Fatalf("imported assets must stay in scope after the first ledger row: in scope=%d err=%v", len(inScope), err)
	}
	scopes, err := m.pg.Assets().ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range scopes {
		if scope.Source != "manual" {
			t.Fatalf("imported scope must be recorded as operator scope, got %+v", scopes)
		}
	}
	if len(scopes) != 2 {
		t.Fatalf("import should record exactly its two targets, got %+v", scopes)
	}
}

func TestAssetImportDoesNotWidenExistingLedger(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	taskID := importTestTask(t, m, "import existing ledger")
	defer m.pg.Exec(`DELETE FROM assets WHERE domain='outside.import-scope.example'`)
	if err := m.pg.Assets().AddAutoScope(taskID, "subdomain", "approved.import-scope.example", "", ""); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	code, out := importAssets(t, s, `{"task_id":`+jsonInt(taskID)+`,"assets":[{"type":"subdomain","domain":"outside.import-scope.example"}]}`)
	if code != http.StatusOK {
		t.Fatalf("import status=%d body=%v", code, out)
	}
	if pending, _ := out["scope_pending"].([]any); len(pending) != 1 {
		t.Fatalf("import into an existing scope must report the asset as scope_pending: %v", out)
	}
	scopes, err := m.pg.Assets().ListTaskScope(taskID)
	if err != nil || len(scopes) != 1 {
		t.Fatalf("asset:write import must not widen an existing scope: %+v err=%v", scopes, err)
	}
	if inScope, _ := m.pg.Assets().GetByIDsInScope(taskID, importedIDs(t, out)); len(inScope) != 0 {
		t.Fatalf("imported asset outside the ledger must stay out of scope, got %d", len(inScope))
	}
}

func TestAssetImportReportsScopeFailure(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	taskID := importTestTask(t, m, "import scope failure")
	defer m.pg.Exec(`DELETE FROM assets WHERE domain='broken.import-scope.example'`)
	failScopeInsertsFor(t, m.pg, "import", "broken.import-scope.example")
	s := &Server{m: m}
	code, out := importAssets(t, s, `{"task_id":`+jsonInt(taskID)+`,"assets":[{"type":"subdomain","domain":"broken.import-scope.example"}]}`)
	if code != http.StatusInternalServerError || !strings.Contains(out["scope_error"].(string), "injected task_scope failure") {
		t.Fatalf("a failed scope write must fail the import visibly: status=%d body=%v", code, out)
	}
}

func TestCreateTaskFailsWhenSeedScopeFails(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	defer m.pg.Exec(`DELETE FROM assets WHERE domain='seed-fail.import-scope.example'`)
	failScopeInsertsFor(t, m.pg, "seed", "seed-fail.import-scope.example")
	s := &Server{m: m}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", bytes.NewBufferString(`{"description":"seed failure","goal":"test https://seed-fail.import-scope.example"}`))
	rec := httptest.NewRecorder()
	s.createTask(rec, req)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "injected task_scope failure") {
		t.Fatalf("seed scope failure must fail task creation: status=%d body=%s", rec.Code, rec.Body)
	}
	var taskID int64
	var status string
	if err := m.pg.QueryRow(`SELECT id, status FROM tasks WHERE goal='test https://seed-fail.import-scope.example' ORDER BY id DESC LIMIT 1`).Scan(&taskID, &status); err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteTask(taskID)
	if status != "failed" {
		t.Fatalf("task whose seed scope failed must not stay runnable, status=%s", status)
	}
}

func jsonInt(n int64) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}
