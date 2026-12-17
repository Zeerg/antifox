package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"antifox/db"
)

func TestInsertAssetsGlobalGateHasNoSideEffects(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	const domain = "blocked-scope.example"
	rule, err := d.CreateAssetInterceptRule("fuzzy_domain", domain, "scope guard test", true, nil)
	if err != nil {
		t.Skipf("asset rules unavailable: %v", err)
	}
	defer d.DeleteAssetInterceptRule(rule.ID)                                     //nolint:errcheck
	defer d.Exec(`DELETE FROM assets WHERE domain LIKE '%blocked-scope.example'`) //nolint:errcheck

	ts := NewToolSet(nil, "worker")
	ts.SetAssetStore(d.Assets(), d.Companies())
	raw := json.RawMessage(`{"assets":[{"type":"subdomain","domain":"api.blocked-scope.example","record_type":"A","record_value":["192.0.2.44"]}]}`)
	res, err := ts.insertAssets().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "asset scope gate rejected") {
		t.Fatalf("blocked insertion not explained: %s", res.Flatten())
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE domain LIKE '%blocked-scope.example' OR ip='192.0.2.44'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("scope rejection performed %d asset side effects", count)
	}
}

func TestAssetRuleLoadFailureFailsClosed(t *testing.T) {
	handle, err := sql.Open("pgx", "postgres://127.0.0.1:1/unused")
	if err != nil {
		t.Fatal(err)
	}
	d := &db.DB{DB: handle}
	ts := NewToolSet(nil, "worker")
	ts.SetAssetStore(d.Assets(), d.Companies())
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	res, err := ts.insertAssets().Call(context.Background(), json.RawMessage(`{"assets":[{"type":"ip","ip":"192.0.2.50"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "failed closed") || !strings.Contains(res.Flatten(), "no assets were written") {
		t.Fatalf("rule load failure was not closed and readable: %s", res.Flatten())
	}
	intentTools := NewToolSet(d.Exploration(1), "planner")
	intentTools.SetAssetStore(d.Assets(), d.Companies())
	_, err = intentTools.addOneIntent(intentItem{Summary: "must not be written", AssetIDs: []json.RawMessage{json.RawMessage("1")}})
	if err == nil || !strings.Contains(err.Error(), "failed closed") || !strings.Contains(err.Error(), "intent was not created") {
		t.Fatalf("intent rule-load failure did not fail closed: %v", err)
	}
}

func TestTaskScopedAssetQueriesAndIntentGate(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task1, err := d.CreateTask("scope 1", "scope 1", "verify", "", nil, 0)
	if err != nil {
		t.Skipf("task setup unavailable: %v", err)
	}
	task2, err := d.CreateTask("scope 2", "scope 2", "verify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task1.ID)                                                //nolint:errcheck
	defer d.DeleteTask(task2.ID)                                                //nolint:errcheck
	defer d.Exec(`DELETE FROM assets WHERE domain LIKE '%scoped-task.example'`) //nolint:errcheck
	const domain = "scoped-task.example"
	id1, err := d.Assets().UpsertSubdomain(db.UpsertSubdomainReq{Domain: "one." + domain, TaskID: task1.ID})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := d.Assets().UpsertSubdomain(db.UpsertSubdomainReq{Domain: "two." + domain, TaskID: task2.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Assets().DeleteByIDs([]int64{id1, id2}) //nolint:errcheck
	allow, err := d.Assets().CreateTaskInterceptRule(task1.ID, "allow", "exact_domain", "one."+domain, "authorized", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Assets().DeleteTaskInterceptRule(task1.ID, allow.ID) //nolint:errcheck

	ts := NewToolSet(d.Exploration(task1.ExplorationID), "planner")
	ts.SetTaskID(task1.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	res, err := ts.listAssets().Call(context.Background(), json.RawMessage(`{"dsl":"domain=scoped-task.example"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Flatten(), "two."+domain) || !strings.Contains(res.Flatten(), "one."+domain) {
		t.Fatalf("task-scoped DSL leaked or omitted assets: %s", res.Flatten())
	}
	res, err = ts.listAssets().Call(context.Background(), json.RawMessage(`{"id":`+jsonNumber(id2)+`}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Flatten(), "two."+domain) {
		t.Fatalf("direct id escaped task scope: %s", res.Flatten())
	}
	override := `{"task_id":` + jsonNumber(task2.ID) + `,"assets":[{"type":"subdomain","domain":"override.scoped-task.example"}]}`
	res, err = ts.insertAssets().Call(context.Background(), json.RawMessage(override), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "scope gate rejected") {
		t.Fatalf("explicit task_id bypassed the bound task gate: %s", res.Flatten())
	}
	_, err = ts.addOneIntent(intentItem{Summary: "test unauthorized asset", AssetIDs: []json.RawMessage{json.RawMessage(jsonNumber(id2))}})
	if err == nil || !strings.Contains(err.Error(), "authorized asset scope") {
		t.Fatalf("out-of-scope intent was not rejected: %v", err)
	}
}

func TestTaskScopeLedgerAuthorizesScopedQueriesAndCoverageIntent(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task1, err := d.CreateTask("ledger scope 1", "ledger scope 1", "verify", "", nil, 0)
	if err != nil {
		t.Skipf("task setup unavailable: %v", err)
	}
	task2, err := d.CreateTask("ledger scope 2", "ledger scope 2", "verify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task1.ID) //nolint:errcheck
	defer d.DeleteTask(task2.ID) //nolint:errcheck
	if err := d.SetCoverageRequired(task1.ID, true); err != nil {
		t.Fatal(err)
	}

	const domain = "scope-ledger-only.example"
	assetID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://" + domain})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Assets().DeleteByIDs([]int64{assetID}) //nolint:errcheck
	if _, err := d.Assets().AddAgentScope(task1.ID, "subdomain", domain, "explicit ledger authorization", "agent"); err != nil {
		t.Fatal(err)
	}

	tools1 := NewToolSet(d.Exploration(task1.ExplorationID), "planner")
	tools1.SetTaskID(task1.ID)
	tools1.SetAssetStore(d.Assets(), d.Companies())
	for _, input := range []string{`{"dsl":"domain=scope-ledger-only.example"}`, `{"id":` + jsonNumber(assetID) + `}`} {
		res, err := tools1.listAssets().Call(context.Background(), json.RawMessage(input), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(res.Flatten(), domain) {
			t.Fatalf("task_scope-only asset missing from scoped query %s: %s", input, res.Flatten())
		}
	}
	if _, err := d.Exploration(task1.ExplorationID).AddGoal(map[string]any{"text": "verify ledger scope"}, "test"); err != nil {
		t.Fatal(err)
	}
	intentID, err := EnsureCoverageIntent(d.Assets(), d.Exploration(task1.ExplorationID), task1.ID)
	if err != nil || intentID == 0 {
		t.Fatalf("task_scope-only coverage intent was not authorized: id=%d err=%v", intentID, err)
	}

	tools2 := NewToolSet(d.Exploration(task2.ExplorationID), "planner")
	tools2.SetTaskID(task2.ID)
	tools2.SetAssetStore(d.Assets(), d.Companies())
	res, err := tools2.listAssets().Call(context.Background(), json.RawMessage(`{"id":`+jsonNumber(assetID)+`}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Flatten(), domain) {
		t.Fatalf("task_scope membership leaked into another task: %s", res.Flatten())
	}
	_, err = tools2.addOneIntent(intentItem{Summary: "cross task scope", AssetIDs: []json.RawMessage{json.RawMessage(jsonNumber(assetID))}})
	if err == nil || !strings.Contains(err.Error(), "authorized asset scope") {
		t.Fatalf("other task's task_scope asset was not rejected: %v", err)
	}
}

func jsonNumber(id int64) string {
	raw, _ := json.Marshal(id)
	return string(raw)
}

func TestFactAndFindingWritesCannotEscapeTaskScope(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("write scope", "write scope", "verify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID) //nolint:errcheck
	other, err := d.CreateTask("other write scope", "other write scope", "verify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID) //nolint:errcheck

	inScopeID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://in-scope-write.example"})
	if err != nil {
		t.Fatal(err)
	}
	outScopeID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://out-scope-write.example"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Assets().DeleteByIDs([]int64{inScopeID, outScopeID}) //nolint:errcheck
	if _, err := d.Assets().AddAgentScope(task.ID, "subdomain", "in-scope-write.example", "authorized", "manual"); err != nil {
		t.Fatal(err)
	}
	otherIntent, err := d.Exploration(other.ExplorationID).AddIntent(map[string]any{"summary": "foreign"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Companies())

	if _, err := tools.recordOneFact(factItem{
		Summary: "out of scope anchor", IntentID: json.RawMessage(jsonNumber(otherIntent)),
		AssetIDs: []json.RawMessage{json.RawMessage(jsonNumber(outScopeID))},
	}, 0); err == nil {
		t.Fatal("fact accepted a foreign intent and out-of-scope asset")
	}
	if _, err := tools.recordOneFact(factItem{
		Summary: "out of scope anchor", AssetIDs: []json.RawMessage{json.RawMessage(jsonNumber(outScopeID))},
	}, 0); err == nil {
		t.Fatal("fact accepted an out-of-scope asset")
	}
}
