package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"antifox/db"
	"antifox/engagement/delivery"
)

func TestPlannerPromptEvidenceGatedConclusions(t *testing.T) {
	for _, want := range []string{"conclude_goal", "not_achieved", "inconclusive", "Never call goal_met to end a planning round"} {
		if !strings.Contains(plannerDefaultTmpl, want) {
			t.Fatalf("planner prompt missing %q", want)
		}
	}
	if !strings.Contains(workerDefaultTmpl, "submit_deliverable") {
		t.Fatal("worker prompt missing submit_deliverable guidance")
	}
}

func setupAgentGoalTask(t *testing.T, name string) (*db.DB, *db.Task, *db.ExplorationStore, int64) {
	t.Helper()
	d := testDB(t)
	task, err := d.CreateTask(name, name, "complete the goal with evidence", "", nil, 0)
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.DeleteTask(task.ID)
		d.Close()
	})
	exploration := d.Exploration(task.ExplorationID)
	goalID, err := exploration.AddGoal(map[string]any{"text": "goal " + name}, "test")
	if err != nil {
		t.Fatal(err)
	}
	return d, task, exploration, goalID
}

func TestGoalMetCannotBypassEvidenceBasedCompletion(t *testing.T) {
	d, task, exploration, goalID := setupAgentGoalTask(t, "goal-met-no-bypass")
	_ = d
	tools := NewToolSet(exploration, "planner")
	tools.SetTaskID(task.ID)
	result, err := tools.goalMet().Call(context.Background(), []byte(`{"reason":"round finished"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result.Flatten(), "blocked") {
		t.Fatalf("goal_met without conclusions was not blocked: %s", result.Flatten())
	}
	if tools.GoalMet {
		t.Fatal("goal_met bypassed evidence-based completion")
	}
	goal, _ := exploration.GetNode(goalID)
	if goal == nil || goal.State != "open" {
		t.Fatalf("goal mutated by blocked goal_met: %+v", goal)
	}
	complete, _, pending, err := d.GoalCompletionStatus(task.ID)
	if err != nil || complete || len(pending) != 1 || pending[0] != goalID {
		t.Fatalf("completion status after blocked goal_met = %v pending=%v err=%v", complete, pending, err)
	}
}

func TestNegativeConclusionProposalDoesNotComplete(t *testing.T) {
	d, task, exploration, goalID := setupAgentGoalTask(t, "negative-no-completion")
	factID, err := exploration.AddNode(db.KindFact, map[string]any{
		"summary": "tested the route and observed no exposure", "evidence": "probe output", "confidence": "observed",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(exploration, "planner")
	tools.SetTaskID(task.ID)
	input, _ := json.Marshal(map[string]any{
		"goal_id": goalID, "outcome": db.GoalOutcomeNotAchieved,
		"reason": "scope tested with observed evidence", "evidence_ids": []int64{factID},
	})
	result, err := tools.concludeGoal().Call(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result.Flatten(), "awaiting_review") || !strings.Contains(result.Flatten(), "proposed") {
		t.Fatalf("negative conclusion response not proposed: %s", result.Flatten())
	}
	if tools.GoalMet {
		t.Fatal("negative proposal marked task complete")
	}
	goal, _ := exploration.GetNode(goalID)
	if goal == nil || goal.State != "open" {
		t.Fatalf("negative proposal changed goal state: %+v", goal)
	}
	complete, _, pending, err := d.GoalCompletionStatus(task.ID)
	if err != nil || complete || len(pending) != 1 || pending[0] != goalID {
		t.Fatalf("negative proposal completion status = %v pending=%v err=%v", complete, pending, err)
	}
	blocked, err := tools.goalMet().Call(context.Background(), []byte(`{"reason":"negative proposed"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(blocked.Flatten(), "blocked") || tools.GoalMet {
		t.Fatalf("goal_met bypassed pending negative conclusion: %s GoalMet=%v", blocked.Flatten(), tools.GoalMet)
	}

	// Approval is the only path that transitions the goal; it still requires an
	// operator actor.
	negativeID, err := exploration.DB().ProposeGoalConclusion(task.ID, goalID, db.GoalOutcomeNotAchieved, "retry proposal after reject", "planner", []int64{factID})
	if err == nil {
		t.Fatalf("second active conclusion accepted: %+v", negativeID)
	}
	var conclusionID int64
	if err := d.QueryRow(`SELECT id FROM task_goal_conclusions WHERE task_id=$1 AND goal_node_id=$2`, task.ID, goalID).Scan(&conclusionID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReviewGoalConclusion(task.ID, conclusionID, true, "operator", "approved negative"); err != nil {
		t.Fatalf("operator approval: %v", err)
	}
	complete, resultStr, _, err := d.GoalCompletionStatus(task.ID)
	if err != nil || !complete || resultStr != db.GoalOutcomeNotAchieved {
		t.Fatalf("after approval = complete:%v result:%q err:%v", complete, resultStr, err)
	}
	// Now the evidence-gated final check may succeed.
	final, err := tools.goalMet().Call(context.Background(), []byte(`{"reason":"all goals concluded"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !tools.GoalMet || !strings.Contains(final.Flatten(), "acknowledged") {
		t.Fatalf("goal_met after approval = %s GoalMet=%v", final.Flatten(), tools.GoalMet)
	}
}

func TestFinalBudgetModeBlocksAddIntent(t *testing.T) {
	d, task, exploration, _ := setupAgentGoalTask(t, "final-budget")
	if ok, err := d.SetTaskProofContract(task.ID, db.TaskModeProof, 2); err != nil || !ok {
		t.Fatalf("set proof contract = %v %v", ok, err)
	}
	tools := NewToolSet(exploration, "planner")
	tools.SetTaskID(task.ID)

	// Round 1 of 2: new work is still allowed.
	allowed, used, limit, err := d.ReservePlannerRound(task.ID)
	if err != nil || !allowed || used != 1 || limit != 2 {
		t.Fatalf("reserve round 1 = %v %d %d %v", allowed, used, limit, err)
	}
	ok, err := tools.addOneIntent(intentItem{Summary: "first direction while budget remains"})
	if err != nil || ok == 0 {
		t.Fatalf("first add_intent blocked while budget remained: id=%d err=%v", ok, err)
	}
	// Round 2 of 2: final mode blocks add_intent.
	allowed, used, limit, err = d.ReservePlannerRound(task.ID)
	if err != nil || !allowed || used != 2 || limit != 2 {
		t.Fatalf("reserve round 2 = %v %d %d %v", allowed, used, limit, err)
	}
	input, _ := json.Marshal(map[string]any{"summary": "must not be created in final budget mode"})
	result, err := tools.addIntent().Call(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	finalMode := result.Flatten()
	if !strings.Contains(finalMode, "new work blocked") || !strings.Contains(finalMode, "budget exhausted") {
		t.Fatalf("final budget mode did not block add_intent: %s", finalMode)
	}
	intents, err := exploration.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 {
		t.Fatalf("final-mode add_intent created work: intents=%d", len(intents))
	}
	for _, n := range intents {
		if strings.Contains(string(n.Payload), "must not be created") {
			t.Fatalf("blocked summary persisted: %s", n.Payload)
		}
	}
}

func TestSubmitDeliverableUsesBoundIntentAndHostSnapshot(t *testing.T) {
	d, task, exploration, _ := setupAgentGoalTask(t, "submit-deliverable")
	intentID, err := exploration.AddIntent(map[string]any{"summary": "produce deliverable"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	otherIntentID, err := exploration.AddIntent(map[string]any{"summary": "other intent"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(exploration, "worker")
	tools.SetTaskID(task.ID)
	tools.SetOwnerNode(intentID)

	// Without a host callback the tool fails safely and writes nothing.
	res, err := tools.submitDeliverable().Call(context.Background(), []byte(`{"source_path":"deliverables/report.md"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "unavailable") {
		t.Fatalf("missing snapshot callback did not fail safely: %s", res.Flatten())
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM task_deliverables WHERE task_id=$1`, task.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed submit recorded %d rows (err=%v)", count, err)
	}

	// Host callback snapshots/hashes the real file; model-supplied hash/size and
	// intent_id are ignored.
	ws := t.TempDir()
	dest := t.TempDir()
	data := []byte("real deliverable contents\n")
	filePath := filepath.Join(ws, "deliverables", "report.md")
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filePath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	size, sha, err := delivery.HashFile(filePath)
	if err != nil {
		t.Fatal(err)
	}
	tools.SetDeliverableSnapshotter(WorkspaceDeliverableSnapshotter(ws, dest))
	req, _ := json.Marshal(map[string]any{
		"source_path": "deliverables/report.md",
		"intent_id":   otherIntentID, // caller-supplied intent must be ignored
		"sha256":      strings.Repeat("0", 64),
		"size":        1,
	})
	res, err = tools.submitDeliverable().Call(context.Background(), req, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "unverified") {
		t.Fatalf("submit response missing unverified status: %s", res.Flatten())
	}
	var (
		gotIntent int64
		gotSize   int64
		gotSHA    string
		gotBy     string
		gotStatus string
	)
	if err := d.QueryRow(`SELECT producing_intent_id, size, sha256, declared_by, verification_status
FROM task_deliverables WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, task.ID).
		Scan(&gotIntent, &gotSize, &gotSHA, &gotBy, &gotStatus); err != nil {
		t.Fatal(err)
	}
	if gotIntent != intentID {
		t.Fatalf("producing_intent_id=%d, want bound intent %d", gotIntent, intentID)
	}
	if gotSize != size || gotSHA != sha {
		t.Fatalf("recorded size/sha = (%d,%s), want host snapshot (%d,%s)", gotSize, gotSHA, size, sha)
	}
	if gotBy != "worker" || gotStatus != db.DeliverableUnverified {
		t.Fatalf("declared_by/status = %q/%q", gotBy, gotStatus)
	}
	deliverables, err := d.ListDeliverables(task.ID)
	if err != nil || len(deliverables) != 1 {
		t.Fatalf("ListDeliverables = %+v err=%v", deliverables, err)
	}
	declared := deliverables[0]
	if declared.SnapshotStoredPath == "" || declared.SnapshotSize != size || declared.SnapshotSHA256 != sha || declared.SnapshotCreatedAt == nil {
		t.Fatalf("declaration did not persist snapshot metadata: %+v", declared)
	}
	if err := delivery.Verify(delivery.Snapshot{
		SourcePath: declared.SourcePath,
		StoredPath: declared.SnapshotStoredPath,
		Size:       declared.SnapshotSize,
		SHA256:     declared.SnapshotSHA256,
	}, dest); err != nil {
		t.Fatalf("persisted declaration snapshot does not verify: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, filepath.Base(filePath))); err == nil {
		t.Fatalf("unexpected raw file in snapshot destination")
	}
}
