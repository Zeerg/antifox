package agent

import (
	"context"
	"sort"
	"strings"
	"testing"

	"antifox/db"
)

func scopedAssetIDs(t *testing.T, d *db.DB, taskID int64, ids ...int64) []int64 {
	t.Helper()
	assets, err := d.Assets().GetByIDsInScope(taskID, ids)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]int64, 0, len(assets))
	for _, asset := range assets {
		out = append(out, asset.ID)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// legacyLinkedTask creates a task whose assets are linked only through
// task_ids, the way tasks created before task_scope look after an upgrade.
func legacyLinkedTask(t *testing.T, d *db.DB, host, ip string) (*db.Task, []int64) {
	t.Helper()
	task, err := d.CreateTask("legacy scope", "legacy scope", "keep linked assets", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Exec(`UPDATE tasks SET scope_carried=false WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	serviceID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://" + host, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	ipID, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: ip, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id IN ($1,$2)`, serviceID, ipID) })
	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, task.ID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("legacy task must start without scope rows: rows=%d err=%v", rows, err)
	}
	if got := scopedAssetIDs(t, d, task.ID, serviceID, ipID); len(got) != 2 {
		t.Fatalf("task_ids linkage should be in scope before the ledger exists, got %v", got)
	}
	return task, []int64{serviceID, ipID}
}

func TestInsertAssetsKeepsTaskIDsLinkedAssetsInScope(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, legacy := legacyLinkedTask(t, d, "legacy-carry.example.net", "198.51.100.23")
	defer d.Exec(`DELETE FROM assets WHERE domain='legacy-carry-new.example.net'`)

	tools := NewToolSet(nil, "test")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Companies())
	out := callInsertAssets(t, tools, map[string]any{
		"assets": []any{map[string]any{"type": "service", "url": "https://legacy-carry-new.example.net"}},
	})
	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Fatalf("insert_assets errors: %v", errs)
	}
	// The carried linkage is the task's scope, so a new target is an expansion
	// that waits for operator approval.
	if pending, _ := out["scope_pending"].([]any); len(pending) != 1 {
		t.Fatalf("new target on a task with carried scope should be scope_pending: %v", out)
	}

	got := scopedAssetIDs(t, d, task.ID, legacy...)
	if len(got) != 2 || got[0] != legacy[0] || got[1] != legacy[1] {
		t.Fatalf("assets linked through task_ids left the scope after insert_assets: in scope %v, want %v", got, legacy)
	}
	hits, err := d.Assets().CheckAssetsIntercept(task.ID, legacy)
	if err != nil || len(hits) != 0 {
		t.Fatalf("linked assets must pass the scope gate: hits=%+v err=%v", hits, err)
	}
}

func TestAddTaskScopeOnLinkedTaskKeepsLinkageAndNeedsApproval(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, legacy := legacyLinkedTask(t, d, "legacy-agent.example.net", "198.51.100.24")

	tools := NewToolSet(nil, "test")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Companies())
	res, err := tools.addTaskScope().Call(context.Background(), []byte(`{"kind":"subdomain","value":"other.example.net","reason":"agent bootstrap"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "requires operator approval") {
		t.Fatalf("a task with linked assets already has a scope; agent expansion must need approval: %s", res.Flatten())
	}
	if got := scopedAssetIDs(t, d, task.ID, legacy...); len(got) != 2 {
		t.Fatalf("linked assets must stay in scope after a rejected add_task_scope, got %v", got)
	}
}

func TestFirstInsertDoesNotScopeDerivedAssets(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("fresh scope", "fresh scope", "scope only the explicit target", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	defer d.Exec(`DELETE FROM assets WHERE domain IN ('fresh-carry.derived-scope.example','derived-scope.example') OR ip='198.51.100.25'`)

	tools := NewToolSet(nil, "test")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Companies())
	out := callInsertAssets(t, tools, map[string]any{
		"assets": []any{map[string]any{"type": "service", "url": "https://fresh-carry.derived-scope.example", "ip": "198.51.100.25"}},
	})
	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Fatalf("insert_assets errors: %v", errs)
	}
	scopes, err := d.Assets().ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 1 || scopes[0].Kind != "subdomain" || scopes[0].Domain != "fresh-carry.derived-scope.example" {
		t.Fatalf("only the explicit target may enter a new task's scope, got %+v", scopes)
	}
	var rootID, ipID int64
	if err := d.QueryRow(`SELECT id FROM assets WHERE type='root_domain' AND domain='derived-scope.example'`).Scan(&rootID); err != nil {
		t.Fatalf("root domain side effect missing: %v", err)
	}
	if err := d.QueryRow(`SELECT id FROM assets WHERE type='ip' AND ip='198.51.100.25'`).Scan(&ipID); err != nil {
		t.Fatalf("ip side effect missing: %v", err)
	}
	if got := scopedAssetIDs(t, d, task.ID, rootID, ipID); len(got) != 0 {
		t.Fatalf("derived assets must stay out of scope, got %v", got)
	}
}

// failScopeInsertsFor makes every task_scope insert for domain fail, so tests
// can prove that a scope bootstrap failure is reported instead of swallowed.
func failScopeInsertsFor(t *testing.T, d *db.DB, name, domain string) {
	t.Helper()
	fn := "antifox_test_fail_scope_" + name
	if _, err := d.Exec(`CREATE OR REPLACE FUNCTION ` + fn + `() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'injected task_scope failure'; END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`CREATE TRIGGER ` + fn + ` BEFORE INSERT ON task_scope FOR EACH ROW
WHEN (NEW.domain = '` + domain + `') EXECUTE FUNCTION ` + fn + `()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DROP TRIGGER IF EXISTS ` + fn + ` ON task_scope`)
		_, _ = d.Exec(`DROP FUNCTION IF EXISTS ` + fn + `()`)
	})
}

func TestInsertAssetsReportsAutoScopeFailure(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("auto scope failure", "auto scope failure", "report scope errors", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	defer d.Exec(`DELETE FROM assets WHERE domain='auto-fail.scope-errors.example'`)
	failScopeInsertsFor(t, d, "auto", "auto-fail.scope-errors.example")

	tools := NewToolSet(nil, "test")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Companies())
	out := callInsertAssets(t, tools, map[string]any{
		"assets": []any{map[string]any{"type": "subdomain", "domain": "auto-fail.scope-errors.example"}},
	})
	errs, _ := out["errors"].([]any)
	if len(errs) != 1 || !strings.Contains(errs[0].(map[string]any)["error"].(string), "injected task_scope failure") {
		t.Fatalf("a failed auto-scope bootstrap must be reported: %v", out)
	}
}

func TestInsertAssetsFailsClosedWhenCarryFails(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, _ := legacyLinkedTask(t, d, "carry-fail.scope-errors.example", "198.51.100.26")
	defer d.Exec(`DELETE FROM assets WHERE domain='after-carry.scope-errors.example'`)
	failScopeInsertsFor(t, d, "carry", "carry-fail.scope-errors.example")

	tools := NewToolSet(nil, "test")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Companies())
	res, err := tools.insertAssets().Call(context.Background(), []byte(`{"assets":[{"type":"subdomain","domain":"after-carry.scope-errors.example"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "no assets were written") {
		t.Fatalf("a failed carry must stop the batch: %s", res.Flatten())
	}
	var written int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE domain='after-carry.scope-errors.example'`).Scan(&written); err != nil || written != 0 {
		t.Fatalf("no asset may be written after a failed carry: written=%d err=%v", written, err)
	}
}
