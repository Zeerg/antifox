package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"antifox/db"
)

func TestTaskScopeOperatorEndpointExpandsExistingScope(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("scope api", "scope api", "verify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.Assets().AddAutoScope(taskNumericID(t, task.ID), "subdomain", "one.example.com", "", ""); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	body := bytes.NewBufferString(`{"reason":"operator approved","entries":[{"kind":"subdomain","value":"two.example.com"}]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/scope", body)
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.taskScopeAdd(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("scope add status=%d body=%s", rec.Code, rec.Body)
	}
	var response struct {
		Added []db.TaskScope `json:"added"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Added) != 1 || response.Added[0].Source != "manual" || response.Added[0].Domain != "two.example.com" {
		t.Fatalf("scope add response=%+v", response)
	}
	scopes, err := m.pg.Assets().ListTaskScope(taskNumericID(t, task.ID))
	if err != nil || len(scopes) != 2 {
		t.Fatalf("scopes after operator expansion=%+v err=%v", scopes, err)
	}
}

func TestTaskScopeOperatorEndpointKeepsTaskIDsLinkage(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("scope api linkage", "scope api linkage", "verify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := taskNumericID(t, task.ID)
	defer m.pg.DeleteTask(taskID)
	if _, err := m.pg.Exec(`UPDATE tasks SET scope_carried=false WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	linked, err := m.pg.Assets().UpsertSubdomain(db.UpsertSubdomainReq{Domain: "linked.scope-api.example", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.Exec(`DELETE FROM assets WHERE id=$1`, linked)
	s := &Server{m: m}
	body := bytes.NewBufferString(`{"reason":"operator approved","entries":[{"kind":"subdomain","value":"approved.scope-api.example"}]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/scope", body)
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.taskScopeAdd(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("scope add status=%d body=%s", rec.Code, rec.Body)
	}
	inScope, err := m.pg.Assets().GetByIDsInScope(taskID, []int64{linked})
	if err != nil || len(inScope) != 1 {
		t.Fatalf("operator expansion dropped the task_ids-linked asset: in scope=%v err=%v", inScope, err)
	}
}

func taskNumericID(t *testing.T, id string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
