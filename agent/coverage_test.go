package agent

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"antifox/db"
)

func TestCoverageToolsGapIntentAndProofGate(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("agent coverage test", "agent coverage test", "complete HTTP testing", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if err := d.SetCoverageRequired(task.ID, true); err != nil {
		t.Fatal(err)
	}
	exploration := d.Exploration(task.ExplorationID)
	goalID, err := exploration.AddGoal(map[string]any{"text": "complete HTTP testing"}, "test")
	if err != nil {
		t.Fatal(err)
	}

	tools := NewToolSet(exploration, "test")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Companies())
	insert := callInsertAssets(t, tools, map[string]any{
		"assets": []any{map[string]any{"type": "service", "url": "https://agent-coverage.example.com"}},
	})
	defer d.Exec(`DELETE FROM assets WHERE domain='agent-coverage.example.com'`)
	results := insert["results"].([]any)
	assetID := int64(results[0].(map[string]any)["id"].(float64))

	factID, err := exploration.AddNode(db.KindFact, map[string]any{
		"summary": "Tested SQL injection; no injection was found.",
	}, 5, "confirmed", "test", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}

	overview := tools.graphOverviewData()
	coverage, ok := overview["coverage"].(*db.Coverage)
	if !ok || coverage.ClassGaps == nil || len(coverage.ClassGaps.Assets) != 1 {
		t.Fatalf("graph overview lacks class gaps: %#v", overview["coverage"])
	}
	wantMissing := []string{"auth", "authz", "xss", "ssrf", "file", "logic", "exposure"}
	if got := coverage.ClassGaps.Assets[0].Missing; !reflect.DeepEqual(got, wantMissing) {
		t.Fatalf("class gaps: got %v want %v", got, wantMissing)
	}
	if total, ok := overview["done_intents_total"].(int); !ok || total != 0 {
		t.Fatalf("done_intents_total should be exposed as zero, got %#v", overview["done_intents_total"])
	}

	untestedResult, err := tools.listUntestedAssets().Call(context.Background(), []byte(`{"type":"service"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var untested struct {
		Total int `json:"total"`
	}
	if err := json.Unmarshal([]byte(untestedResult.Flatten()), &untested); err != nil {
		t.Fatal(err)
	}
	if untested.Total != 0 {
		t.Fatalf("list_untested_assets should exclude the fact-anchored asset: %s", untestedResult.Flatten())
	}
	scopeResult, err := tools.addTaskScope().Call(context.Background(), []byte(`{"kind":"ip","value":"192.0.2.90","reason":"agent coverage test"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(scopeResult.Flatten(), "requires operator approval") {
		t.Fatalf("add_task_scope must not expand an existing scope without approval: %s", scopeResult.Flatten())
	}

	proofInput, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": factID, "reason": "injection testing finished"})
	proofResult, err := tools.proveGoal().Call(context.Background(), proofInput, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(proofResult.Flatten(), "task completion blocked") || !strings.Contains(proofResult.Flatten(), "auth") {
		t.Fatalf("final proof should be blocked by class gaps: %s", proofResult.Flatten())
	}
	goal, _ := exploration.GetNode(goalID)
	if goal.State != "open" || tools.GoalMet {
		t.Fatalf("blocked proof mutated goal completion: state=%s GoalMet=%v", goal.State, tools.GoalMet)
	}

	intentID, err := EnsureCoverageIntent(d.Assets(), exploration, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if intentID == 0 {
		t.Fatal("coverage backstop should create a gap intent")
	}
	intent, _ := exploration.GetNode(intentID)
	if !strings.Contains(string(intent.Payload), "auth and authz") {
		t.Fatalf("gap intent should target adjacent missing domains: %s", string(intent.Payload))
	}
	duplicateID, err := EnsureCoverageIntent(d.Assets(), exploration, task.ID)
	if err != nil || duplicateID != 0 {
		t.Fatalf("active gap intent must prevent duplicates: id=%d err=%v", duplicateID, err)
	}
}

func TestProvingLastGoalAutoCompletesTask(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("last goal completion test", "last goal completion test", "prove the final goal", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	exploration := d.Exploration(task.ExplorationID)
	goalID, err := exploration.AddGoal(map[string]any{"text": "prove the final goal"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	evidenceID, err := exploration.AddNode(db.KindFact, map[string]any{
		"summary": "The final goal's required verification succeeded.",
	}, 5, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(exploration, "worker")
	tools.SetTaskID(task.ID)
	input, _ := json.Marshal(map[string]any{
		"goal_id": goalID, "evidence_id": evidenceID, "reason": "final verification passed",
	})
	result, err := tools.proveGoal().Call(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	goal, err := exploration.GetNode(goalID)
	if err != nil {
		t.Fatal(err)
	}
	if goal.State != "met" {
		t.Fatalf("goal state=%q, want met", goal.State)
	}
	if !tools.GoalMet {
		t.Fatalf("last goal did not auto-complete the task: %s", result.Flatten())
	}
	if !strings.Contains(result.Flatten(), "auto-judged complete") {
		t.Fatalf("result does not report automatic completion: %s", result.Flatten())
	}
}

func TestFindingNotifierRunsAfterDurableWrite(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("finding notify test", "finding notify test", "notify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	exploration := d.Exploration(task.ExplorationID)
	tools := NewToolSet(exploration, "worker")
	tools.SetTaskID(task.ID)
	intentID, err := exploration.AddIntent(map[string]any{"summary": "test"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	var notifiedIntent int64
	var notifiedSummary string
	tools.SetFindingNotifier(func(intentID int64, summary string) {
		notifiedIntent, notifiedSummary = intentID, summary
		if nodes, err := exploration.ListByKind(db.KindFinding, 10); err != nil || len(nodes) != 1 {
			t.Errorf("finding was not durable before notification: nodes=%d err=%v", len(nodes), err)
		}
	})
	input, _ := json.Marshal(map[string]any{
		"vulnclass": "injection", "severity": "low", "summary": "confirmed test finding", "intent_id": intentID,
	})
	if _, err := tools.addFinding().Call(context.Background(), input, nil); err != nil {
		t.Fatal(err)
	}
	if notifiedIntent != intentID || notifiedSummary != "confirmed test finding" {
		t.Fatalf("finding notification mismatch: intent=%d summary=%q", notifiedIntent, notifiedSummary)
	}
}
