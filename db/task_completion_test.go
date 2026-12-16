package db

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func createConclusionTestTask(t *testing.T, d *DB, name string) (*Task, *ExplorationStore) {
	t.Helper()
	task, err := d.CreateTask(name, name, "test goal", "", nil, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	return task, d.Exploration(task.ExplorationID)
}

func addObservedFact(t *testing.T, es *ExplorationStore, summary string) int64 {
	t.Helper()
	id, err := es.AddNode(KindFact, map[string]any{
		"summary": summary, "detail": "direct evidence " + summary, "evidence": "curl output", "confidence": "observed",
	}, 5, "confirmed", "test", nil)
	if err != nil {
		t.Fatalf("add observed fact: %v", err)
	}
	return id
}

func TestTaskProofContractValidationWithoutDB(t *testing.T) {
	var d *DB
	if _, err := d.SetTaskProofContract(1, "bogus", 3); err == nil {
		t.Fatal("invalid mode must be rejected")
	}
	if _, err := d.SetTaskProofContract(1, TaskModeProof, 0); err == nil {
		t.Fatal("proof mode without rounds must be rejected")
	}
	if _, err := d.SetTaskProofContract(1, TaskModeProof, -1); err == nil {
		t.Fatal("negative rounds must be rejected")
	}
	// Legacy/pentest validation happens before any DB access.
	if _, err := d.SetTaskProofContract(1, TaskModePentest, -1); err == nil {
		t.Fatal("negative rounds must be rejected for pentest mode")
	}
}

func TestTaskProofBudgetReserveAtomicityAndDispatchGate(t *testing.T) {
	d := scratchDB(t)
	task, _ := createConclusionTestTask(t, d, "proof budget")
	got, err := d.GetTask(task.ID)
	if err != nil || got == nil {
		t.Fatalf("get task: %v %+v", err, got)
	}
	if got.TaskMode != TaskModePentest || got.MaxPlannerRounds != 0 || got.PlannerRoundsUsed != 0 || got.CompletionID != "" {
		t.Fatalf("legacy defaults = %+v", got)
	}
	// Legacy/pentest stays allowed without consuming a count.
	for i := 0; i < 3; i++ {
		allowed, used, limit, err := d.ReservePlannerRound(task.ID)
		if err != nil || !allowed || used != 0 || limit != 0 {
			t.Fatalf("legacy reserve #%d = allowed:%v used:%d limit:%d err:%v", i, allowed, used, limit, err)
		}
	}
	if allowed, why, err := d.CanDispatchNewWork(task.ID); err != nil || !allowed || why != "" {
		t.Fatalf("legacy dispatch = %v %q %v", allowed, why, err)
	}

	if ok, err := d.SetTaskProofContract(task.ID, "bogus", 3); err == nil || ok {
		t.Fatalf("invalid mode = %v %v; want error", ok, err)
	}
	if ok, err := d.SetTaskProofContract(task.ID, TaskModeProof, 0); err == nil || ok {
		t.Fatalf("proof zero rounds = %v %v; want error", ok, err)
	}
	if ok, err := d.SetTaskProofContract(task.ID, TaskModeProof, 2); err != nil || !ok {
		t.Fatalf("set proof contract = %v %v", ok, err)
	}
	got, _ = d.GetTask(task.ID)
	if got.TaskMode != TaskModeProof || got.MaxPlannerRounds != 2 || got.PlannerRoundsUsed != 0 {
		t.Fatalf("proof task fields = %+v", got)
	}
	allowed, used, limit, err := d.ReservePlannerRound(task.ID)
	if err != nil || !allowed || used != 1 || limit != 2 {
		t.Fatalf("first proof reserve = %v %d %d %v", allowed, used, limit, err)
	}
	if allowed, why, err := d.CanDispatchNewWork(task.ID); err != nil || !allowed || why != "" {
		t.Fatalf("dispatch during budget = %v %q %v", allowed, why, err)
	}
	allowed, used, limit, err = d.ReservePlannerRound(task.ID)
	if err != nil || !allowed || used != 2 || limit != 2 {
		t.Fatalf("second proof reserve = %v %d %d %v", allowed, used, limit, err)
	}
	// Budget is now exhausted: final mode blocks new work but does not overrun.
	if allowed, why, err := d.CanDispatchNewWork(task.ID); err != nil || allowed || !strings.Contains(why, "exhausted") {
		t.Fatalf("exhausted dispatch = %v %q %v", allowed, why, err)
	}
	allowed, used, limit, err = d.ReservePlannerRound(task.ID)
	if err != nil || allowed || used != 2 || limit != 2 {
		t.Fatalf("exhausted reserve = %v %d %d %v; want false,2,2,nil", allowed, used, limit, err)
	}
	got, _ = d.GetTask(task.ID)
	if got.PlannerRoundsUsed != 2 {
		t.Fatalf("planner_rounds_used=%d, want 2", got.PlannerRoundsUsed)
	}

	// Concurrent reservations never exceed the limit and every allowed call gets
	// a distinct used slot.
	atomicTask, _ := createConclusionTestTask(t, d, "proof budget concurrent")
	if ok, err := d.SetTaskProofContract(atomicTask.ID, TaskModeProof, 7); err != nil || !ok {
		t.Fatalf("set concurrent contract = %v %v", ok, err)
	}
	const callers = 24
	var wg sync.WaitGroup
	results := make(chan struct {
		allowed bool
		used    int
		err     error
	}, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, used, _, err := d.ReservePlannerRound(atomicTask.ID)
			results <- struct {
				allowed bool
				used    int
				err     error
			}{ok, used, err}
		}()
	}
	wg.Wait()
	close(results)
	allowedCount := 0
	seenUsed := map[int]bool{}
	for r := range results {
		if r.err != nil {
			t.Fatalf("concurrent reserve error: %v", r.err)
		}
		if r.allowed {
			allowedCount++
			if r.used <= 0 || r.used > 7 {
				t.Fatalf("allowed reserve returned used=%d", r.used)
			}
			if seenUsed[r.used] {
				t.Fatalf("duplicate used slot %d", r.used)
			}
			seenUsed[r.used] = true
		}
	}
	if allowedCount != 7 {
		t.Fatalf("allowed reservations=%d, want 7", allowedCount)
	}
	final, _ := d.GetTask(atomicTask.ID)
	if final.PlannerRoundsUsed != 7 {
		t.Fatalf("final used=%d, want 7", final.PlannerRoundsUsed)
	}
}

func TestGoalConclusionValidationAutoApprovalAndNegativeReview(t *testing.T) {
	d := scratchDB(t)
	task, es := createConclusionTestTask(t, d, "goal conclusions")
	otherTask, otherES := createConclusionTestTask(t, d, "other goal conclusions")

	goalID, err := es.AddGoal(map[string]any{"text": "prove the goal"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	otherGoalID, err := otherES.AddGoal(map[string]any{"text": "other goal"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	otherFact := addObservedFact(t, otherES, "foreign fact")
	observedA := addObservedFact(t, es, "observed evidence A")
	inferredID, err := es.AddNode(KindFact, map[string]any{
		"summary": "looks closed", "confidence": "inferred",
	}, 5, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	emptyID, err := es.AddNode(KindFact, map[string]any{}, 5, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	blankID, err := es.AddNode(KindFact, map[string]any{"summary": "   "}, 5, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	dismissedID := addObservedFact(t, es, "dismissed evidence")
	if err := es.SetNodeState(dismissedID, "dismissed"); err != nil {
		t.Fatal(err)
	}

	// Wrong task/exploration goal.
	if _, err := d.ProposeGoalConclusion(task.ID, otherGoalID, GoalOutcomeAchieved, "wrong task", "test", []int64{observedA}); err == nil {
		t.Fatal("accepted goal from another task")
	}
	// Wrong evidence exploration.
	if _, err := d.ProposeGoalConclusion(task.ID, goalID, GoalOutcomeAchieved, "wrong evidence", "test", []int64{otherFact}); err == nil {
		t.Fatal("accepted evidence from another task")
	}
	// Goal id that is not a goal node.
	if _, err := d.ProposeGoalConclusion(task.ID, observedA, GoalOutcomeAchieved, "not goal", "test", []int64{observedA}); err == nil {
		t.Fatal("accepted non-goal goal_id")
	}
	// Evidence must be a confirmed fact/finding.
	if _, err := d.ProposeGoalConclusion(task.ID, goalID, GoalOutcomeAchieved, "goal as evidence", "test", []int64{goalID}); err == nil {
		t.Fatal("accepted goal as evidence")
	}
	if _, err := d.ProposeGoalConclusion(task.ID, goalID, GoalOutcomeAchieved, "dismissed", "test", []int64{dismissedID}); err == nil {
		t.Fatal("accepted dismissed evidence")
	}
	if _, err := d.ProposeGoalConclusion(task.ID, goalID, GoalOutcomeAchieved, "empty", "test", []int64{emptyID}); err == nil {
		t.Fatal("accepted empty payload evidence")
	}
	if _, err := d.ProposeGoalConclusion(task.ID, goalID, GoalOutcomeAchieved, "blank", "test", []int64{blankID}); err == nil {
		t.Fatal("accepted blank summary evidence")
	}
	if _, err := d.ProposeGoalConclusion(task.ID, goalID, "bogus", "bad outcome", "test", []int64{observedA}); err == nil {
		t.Fatal("accepted invalid outcome")
	}
	if _, err := d.ProposeGoalConclusion(task.ID, goalID, GoalOutcomeAchieved, "no evidence", "test", nil); err == nil {
		t.Fatal("accepted empty evidence set")
	}
	// Negative conclusions require observed/non-inferred evidence.
	if _, err := d.ProposeGoalConclusion(task.ID, goalID, GoalOutcomeNotAchieved, "inferred negative", "planner", []int64{inferredID}); err == nil {
		t.Fatal("accepted inferred negative conclusion")
	}

	// Positive achieved conclusion auto-approves and marks goal met with a
	// snapshot of the evidence version + payload.
	positive, err := d.ProposeGoalConclusion(task.ID, goalID, GoalOutcomeAchieved, "evidence proves it", "planner", []int64{observedA})
	if err != nil {
		t.Fatalf("positive proposal: %v", err)
	}
	if positive.State != GoalConclusionApproved || positive.Reviewer == "" || positive.ReviewedAt == nil {
		t.Fatalf("positive not auto-approved: %+v", positive)
	}
	if len(positive.Evidence) != 1 || positive.Evidence[0].EvidenceNodeID != observedA || positive.Evidence[0].ContentVersion < 0 {
		t.Fatalf("positive evidence snapshot = %+v", positive.Evidence)
	}
	goal, _ := es.GetNode(goalID)
	if goal.State != "met" {
		t.Fatalf("goal state=%q, want met", goal.State)
	}
	// Only one active conclusion per goal (approved positive blocks another).
	if _, err := d.ProposeGoalConclusion(task.ID, goalID, GoalOutcomeAchieved, "duplicate", "planner", []int64{observedA}); err == nil {
		t.Fatal("accepted second active conclusion for same goal")
	}
	// Review only applies to proposed negative conclusions.
	if _, err := d.ReviewGoalConclusion(task.ID, positive.ID, true, "operator", "should reject"); err == nil {
		t.Fatal("review accepted an already-approved positive conclusion")
	}

	// Negative path: proposed does not mutate goal state or completion.
	negGoal, err := es.AddGoal(map[string]any{"text": "negative goal"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	negative, err := d.ProposeGoalConclusion(task.ID, negGoal, GoalOutcomeNotAchieved, "scope exhausted with observation", "planner", []int64{observedA})
	if err != nil {
		t.Fatalf("negative proposal: %v", err)
	}
	if negative.State != GoalConclusionProposed || negative.ReviewedAt != nil || negative.Reviewer != "" {
		t.Fatalf("negative conclusion = %+v, want proposed", negative)
	}
	negNode, _ := es.GetNode(negGoal)
	if negNode.State != "open" {
		t.Fatalf("negative proposal mutated goal state to %q", negNode.State)
	}
	complete, _, pending, err := d.GoalCompletionStatus(task.ID)
	if err != nil || complete || len(pending) == 0 {
		t.Fatalf("completion after negative proposal = complete:%v pending:%v err:%v", complete, pending, err)
	}
	if ok, why, err := d.CanFinalizeTask(task.ID); err != nil || ok || !strings.Contains(why, "awaiting operator approval") {
		t.Fatalf("finalize after negative proposal = %v %q %v", ok, why, err)
	}
	// Second active proposal on the same goal is rejected.
	if _, err := d.ProposeGoalConclusion(task.ID, negGoal, GoalOutcomeNotAchieved, "duplicate", "planner", []int64{observedA}); err == nil {
		t.Fatal("accepted second active negative conclusion")
	}
	// Rejection records reviewer/time and leaves the goal open; a fresh proposal
	// is then allowed.
	rejected, err := d.ReviewGoalConclusion(task.ID, negative.ID, false, "operator", "need more probes")
	if err != nil {
		t.Fatalf("reject negative: %v", err)
	}
	if rejected.State != GoalConclusionRejected || rejected.Reviewer != "operator" || rejected.ReviewNote != "need more probes" || rejected.ReviewedAt == nil {
		t.Fatalf("rejected conclusion = %+v", rejected)
	}
	negNode, _ = es.GetNode(negGoal)
	if negNode.State != "open" {
		t.Fatalf("rejection mutated goal state to %q", negNode.State)
	}
	if _, err := d.ReviewGoalConclusion(task.ID, negative.ID, true, "operator", "late"); err == nil {
		t.Fatal("re-review of rejected conclusion succeeded")
	}

	// Evidence version mutation blocks approval of a proposed negative.
	versionFact := addObservedFact(t, es, "versioned evidence")
	negVersion, err := d.ProposeGoalConclusion(task.ID, negGoal, GoalOutcomeNotAchieved, "negative with version", "planner", []int64{versionFact})
	if err != nil {
		t.Fatalf("propose versioned negative: %v", err)
	}
	if _, err := d.Exec(`UPDATE exploration_nodes SET content_version=content_version+1 WHERE id=$1`, versionFact); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReviewGoalConclusion(task.ID, negVersion.ID, true, "operator", "approve stale"); err == nil || !strings.Contains(err.Error(), "content_version") {
		t.Fatalf("approval with mutated evidence version = %v; want version error", err)
	}
	// The failed review left the conclusion proposed and the goal open.
	negNode, _ = es.GetNode(negGoal)
	if negNode.State != "open" {
		t.Fatalf("blocked approval mutated goal state to %q", negNode.State)
	}

	// Dismissal also blocks approval.
	dismissFact := addObservedFact(t, es, "dismissible evidence")
	negDismissGoal, _ := es.AddGoal(map[string]any{"text": "dismissal goal"}, "test")
	negDismiss, err := d.ProposeGoalConclusion(task.ID, negDismissGoal, GoalOutcomeNotAchieved, "negative to dismiss", "planner", []int64{dismissFact})
	if err != nil {
		t.Fatalf("propose dismiss negative: %v", err)
	}
	if err := es.SetNodeState(dismissFact, "dismissed"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReviewGoalConclusion(task.ID, negDismiss.ID, true, "operator", "approve dismissed"); err == nil {
		t.Fatal("approval with dismissed evidence succeeded")
	}

	// A fresh negative conclusion on a clean evidence snapshot can be approved,
	// setting the goal state to not_achieved (never abandoned).
	cleanGoal, _ := es.AddGoal(map[string]any{"text": "clean negative goal"}, "test")
	cleanFact := addObservedFact(t, es, "clean observed negative")
	cleanNegative, err := d.ProposeGoalConclusion(task.ID, cleanGoal, GoalOutcomeNotAchieved, "clean negative", "planner", []int64{cleanFact})
	if err != nil {
		t.Fatalf("propose clean negative: %v", err)
	}
	if _, err := d.ReviewGoalConclusion(task.ID, cleanNegative.ID, true, "", "missing actor"); err == nil {
		t.Fatal("review accepted empty reviewer")
	}
	approved, err := d.ReviewGoalConclusion(task.ID, cleanNegative.ID, true, "operator", "verified")
	if err != nil {
		t.Fatalf("approve clean negative: %v", err)
	}
	if approved.State != GoalConclusionApproved || approved.Reviewer != "operator" || approved.ReviewedAt == nil {
		t.Fatalf("approved negative = %+v", approved)
	}
	cleanNode, _ := es.GetNode(cleanGoal)
	if cleanNode.State != GoalStateNotAchieved {
		t.Fatalf("approved negative goal state=%q, want %q", cleanNode.State, GoalStateNotAchieved)
	}
	if _, err := d.ReviewGoalConclusion(task.ID, cleanNegative.ID, true, "operator", "again"); err == nil {
		t.Fatal("re-review of approved conclusion succeeded")
	}

	// GoalCompletionStatus reports achieved/not_achieved/mixed and lists goals
	// with no conclusions as pending.
	mixedTask, mixedES := createConclusionTestTask(t, d, "mixed outcomes")
	mixedGoal1, _ := mixedES.AddGoal(map[string]any{"text": "achieved goal"}, "test")
	mixedGoal2, _ := mixedES.AddGoal(map[string]any{"text": "negative goal"}, "test")
	mixedPendingGoal, _ := mixedES.AddGoal(map[string]any{"text": "pending goal"}, "test")
	mixedFact := addObservedFact(t, mixedES, "mixed evidence")
	if complete, _, pending, err := d.GoalCompletionStatus(mixedTask.ID); err != nil || complete || len(pending) != 3 {
		t.Fatalf("pending mixed status = complete:%v pending:%v err:%v", complete, pending, err)
	}
	if _, err := d.ProposeGoalConclusion(mixedTask.ID, mixedGoal1, GoalOutcomeAchieved, "ok", "planner", []int64{mixedFact}); err != nil {
		t.Fatal(err)
	}
	mixedNeg, err := d.ProposeGoalConclusion(mixedTask.ID, mixedGoal2, GoalOutcomeNotAchieved, "negative", "planner", []int64{mixedFact})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReviewGoalConclusion(mixedTask.ID, mixedNeg.ID, true, "operator", "approve"); err != nil {
		t.Fatal(err)
	}
	if complete, _, pending, err := d.GoalCompletionStatus(mixedTask.ID); err != nil || complete || len(pending) != 1 || pending[0] != mixedPendingGoal {
		t.Fatalf("pending after one uncovered = complete:%v pending:%v err:%v", complete, pending, err)
	}
	mixedThird, err := mixedES.AddNode(KindFact, map[string]any{"summary": "third evidence"}, 5, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ProposeGoalConclusion(mixedTask.ID, mixedPendingGoal, GoalOutcomeAchieved, "third", "planner", []int64{mixedThird}); err != nil {
		t.Fatal(err)
	}
	complete, result, pending, err := d.GoalCompletionStatus(mixedTask.ID)
	if err != nil || !complete || result != "mixed" || len(pending) != 0 {
		t.Fatalf("mixed status = complete:%v result:%q pending:%v err:%v", complete, result, pending, err)
	}

	// All-negative task reports not_achieved.
	negativeTask, negativeES := createConclusionTestTask(t, d, "negative result")
	negOnlyGoal, _ := negativeES.AddGoal(map[string]any{"text": "negative only"}, "test")
	negOnlyFact := addObservedFact(t, negativeES, "negative evidence")
	negOnly, err := d.ProposeGoalConclusion(negativeTask.ID, negOnlyGoal, GoalOutcomeNotAchieved, "negative", "planner", []int64{negOnlyFact})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReviewGoalConclusion(negativeTask.ID, negOnly.ID, true, "operator", "approve"); err != nil {
		t.Fatal(err)
	}
	complete, result, _, err = d.GoalCompletionStatus(negativeTask.ID)
	if err != nil || !complete || result != GoalOutcomeNotAchieved {
		t.Fatalf("all-negative status = complete:%v result:%q err:%v", complete, result, err)
	}
	_ = otherTask
}

func TestDeliverableVerificationAndImmutableCompletionManifest(t *testing.T) {
	d := scratchDB(t)
	task, es := createConclusionTestTask(t, d, "proof deliverables")
	otherTask, otherES := createConclusionTestTask(t, d, "other deliverables")
	if ok, err := d.SetTaskProofContract(task.ID, TaskModeProof, 3); err != nil || !ok {
		t.Fatalf("set proof contract = %v %v", ok, err)
	}
	intentID, err := es.AddIntent(map[string]any{"summary": "produce report"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	otherIntentID, err := otherES.AddIntent(map[string]any{"summary": "other intent"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	goalID, _ := es.AddGoal(map[string]any{"text": "deliver the report"}, "test")
	factID := addObservedFact(t, es, "deliverable evidence")
	shaGood := strings.Repeat("a", 64)
	shaBad := strings.Repeat("b", 64)

	// Validation of producing intent / paths / hashes.
	if _, err := d.DeclareDeliverable(task.ID, otherIntentID, "report.md", "worker", 10, shaGood); err == nil {
		t.Fatal("accepted producing intent from another task")
	}
	if _, err := d.DeclareDeliverable(task.ID, factID, "report.md", "worker", 10, shaGood); err == nil {
		t.Fatal("accepted non-intent producing intent")
	}
	for _, badPath := range []string{"", "/etc/passwd", "../report.md", "a/../report.md", "./report.md", "a//b.md", "a\\b.md", "a/"} {
		if _, err := d.DeclareDeliverable(task.ID, intentID, badPath, "worker", 10, shaGood); err == nil {
			t.Fatalf("accepted invalid source path %q", badPath)
		}
	}
	if _, err := d.DeclareDeliverable(task.ID, intentID, "report.md", "worker", 10, "not-a-sha"); err == nil {
		t.Fatal("accepted invalid sha256")
	}
	if _, err := d.DeclareDeliverable(task.ID, intentID, "report.md", "", 10, shaGood); err == nil {
		t.Fatal("accepted empty declared_by")
	}
	if _, err := d.DeclareDeliverable(task.ID, intentID, "report.md", "worker", -1, shaGood); err == nil {
		t.Fatal("accepted negative size")
	}

	dl, err := d.DeclareDeliverable(task.ID, intentID, "report.md", "worker-1", 128, shaGood)
	if err != nil {
		t.Fatalf("declare deliverable: %v", err)
	}
	if dl.VerificationStatus != DeliverableUnverified || dl.DeclaredBy != "worker-1" || dl.SHA256 != shaGood {
		t.Fatalf("declared deliverable = %+v", dl)
	}
	// Producer cannot verify their own declaration.
	if ok, err := d.VerifyDeliverable(task.ID, dl.ID, "worker-1", shaGood); err == nil || ok {
		t.Fatalf("producer self-verify = %v %v; want error", ok, err)
	}
	// Wrong expected hash marks rejected, not verified.
	if ok, err := d.VerifyDeliverable(task.ID, dl.ID, "operator", shaBad); err != nil || ok {
		t.Fatalf("mismatched verify = %v %v; want false,nil", ok, err)
	}
	var status string
	if err := d.QueryRow(`SELECT verification_status FROM task_deliverables WHERE id=$1`, dl.ID).Scan(&status); err != nil || status != DeliverableRejected {
		t.Fatalf("mismatch status=%q err=%v", status, err)
	}
	// Correct expected hash marks verified.
	if ok, err := d.VerifyDeliverable(task.ID, dl.ID, "operator", shaGood); err != nil || !ok {
		t.Fatalf("good verify = %v %v; want true,nil", ok, err)
	}
	if err := d.QueryRow(`SELECT verification_status, verified_by, verified_sha256 FROM task_deliverables WHERE id=$1`, dl.ID).Scan(&status, new(string), new(string)); err != nil || status != DeliverableVerified {
		t.Fatalf("verified status=%q err=%v", status, err)
	}

	// Proof-mode completion gate requires approved goal conclusion and verified
	// deliverables.
	if complete, result, _, err := d.GoalCompletionStatus(task.ID); err == nil && complete {
		t.Fatalf("task complete before conclusion: result=%s", result)
	}
	if _, err := d.ProposeGoalConclusion(task.ID, goalID, GoalOutcomeAchieved, "done", "planner", []int64{factID}); err != nil {
		t.Fatal(err)
	}
	if ok, why, err := d.CanFinalizeTask(task.ID); err != nil || !ok {
		t.Fatalf("finalize after verified deliverable = %v %q %v", ok, why, err)
	}

	// A manifest carrying a changed hash for the verified source is rejected.
	changedFiles := []CompletionFile{{
		SourcePath: "report.md", StoredPath: "snap-report.md", Size: 128, SHA256: shaBad,
		ProducingIntentID: intentID, VerificationStatus: DeliverableVerified,
	}}
	if _, err := d.CreateCompletionManifest(task.ID, changedFiles); err == nil || !strings.Contains(err.Error(), "no longer matches declared hash") {
		t.Fatalf("changed verified hash manifest = %v; want mismatch error", err)
	}
	// Missing verified deliverable is also rejected.
	if _, err := d.CreateCompletionManifest(task.ID, nil); err == nil {
		t.Fatal("manifest without verified deliverable succeeded")
	}
	// Wrong stored path traversal rejected.
	badStored := []CompletionFile{{
		SourcePath: "report.md", StoredPath: "../snap-report.md", Size: 128, SHA256: shaGood,
		ProducingIntentID: intentID, VerificationStatus: DeliverableVerified,
	}}
	if _, err := d.CreateCompletionManifest(task.ID, badStored); err == nil {
		t.Fatal("manifest with traversal stored path succeeded")
	}

	goodFiles := []CompletionFile{{
		SourcePath: "report.md", StoredPath: "snap-report.md", Size: 128, SHA256: shaGood,
		ProducingIntentID: intentID, VerificationStatus: DeliverableVerified,
	}}
	completionID, err := d.CreateCompletionManifest(task.ID, goodFiles)
	if err != nil {
		t.Fatalf("create completion manifest: %v", err)
	}
	if completionID == "" {
		t.Fatal("empty completion id")
	}
	gotTask, _ := d.GetTask(task.ID)
	if gotTask.CompletionID != completionID || gotTask.CompletionResult != GoalOutcomeAchieved {
		t.Fatalf("task completion fields = %+v", gotTask)
	}
	manifest, err := d.GetCompletionManifest(task.ID)
	if err != nil || manifest == nil {
		t.Fatalf("get manifest = %+v %v", manifest, err)
	}
	if manifest.ID != completionID || manifest.TaskID != task.ID || manifest.Result != GoalOutcomeAchieved || len(manifest.Files) != 1 {
		t.Fatalf("manifest = %+v", manifest)
	}
	f := manifest.Files[0]
	if f.SourcePath != "report.md" || f.StoredPath != "snap-report.md" || f.Size != 128 || f.SHA256 != shaGood ||
		f.ProducingIntentID != intentID || f.VerificationStatus != DeliverableVerified {
		t.Fatalf("manifest file = %+v", f)
	}
	// Second completion is rejected.
	if _, err := d.CreateCompletionManifest(task.ID, goodFiles); err == nil {
		t.Fatal("second completion manifest succeeded")
	}
	// New declarations/proposals/reviews are blocked after completion.
	if _, err := d.DeclareDeliverable(task.ID, intentID, "second.md", "worker-1", 1, shaGood); err == nil {
		t.Fatal("declaration accepted after completion")
	}
	// Completion rows are immutable.
	if _, err := d.Exec(`UPDATE task_completions SET result='mixed' WHERE id=$1`, completionID); err == nil {
		t.Fatal("completion header update succeeded")
	}
	if _, err := d.Exec(`DELETE FROM task_completions WHERE id=$1`, completionID); err == nil {
		t.Fatal("completion header delete succeeded")
	}
	if _, err := d.Exec(`UPDATE task_completion_files SET sha256=$1 WHERE completion_id=$2`, shaBad, completionID); err == nil {
		t.Fatal("completion file update succeeded")
	}
	if _, err := d.Exec(`DELETE FROM task_completion_files WHERE completion_id=$1`, completionID); err == nil {
		t.Fatal("completion file delete succeeded")
	}
	// Task deletion cascades the immutable manifest cleanly.
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatalf("delete task with completion cascade: %v", err)
	}
	if manifest, err := d.GetCompletionManifest(task.ID); err != nil || manifest != nil {
		t.Fatalf("manifest after task delete = %+v %v", manifest, err)
	}
	_ = otherTask

	// Proof gate waits for verification and rejects rejected deliverables.
	gateTask, gateES := createConclusionTestTask(t, d, "proof gate")
	if _, err := d.SetTaskProofContract(gateTask.ID, TaskModeProof, 2); err != nil {
		t.Fatal(err)
	}
	gateGoal, _ := gateES.AddGoal(map[string]any{"text": "gate goal"}, "test")
	gateIntent, _ := gateES.AddIntent(map[string]any{"summary": "gate intent"}, 5, nil, "planner")
	gateFact := addObservedFact(t, gateES, "gate evidence")
	if _, err := d.ProposeGoalConclusion(gateTask.ID, gateGoal, GoalOutcomeAchieved, "done", "planner", []int64{gateFact}); err != nil {
		t.Fatal(err)
	}
	if ok, why, err := d.CanFinalizeTask(gateTask.ID); err != nil || ok || !strings.Contains(why, "deliverable") {
		t.Fatalf("proof finalize without deliverable = %v %q %v", ok, why, err)
	}
	gateDL, err := d.DeclareDeliverable(gateTask.ID, gateIntent, "out.txt", "worker-1", 5, shaGood)
	if err != nil {
		t.Fatal(err)
	}
	if ok, why, err := d.CanFinalizeTask(gateTask.ID); err != nil || ok || !strings.Contains(why, "awaiting verification") {
		t.Fatalf("proof finalize unverified = %v %q %v", ok, why, err)
	}
	if ok, err := d.VerifyDeliverable(gateTask.ID, gateDL.ID, "operator", shaGood); err != nil || !ok {
		t.Fatalf("verify gate deliverable = %v %v", ok, err)
	}
	if ok, why, err := d.CanFinalizeTask(gateTask.ID); err != nil || !ok {
		t.Fatalf("proof finalize verified = %v %q %v", ok, why, err)
	}

	// A mixed conclusion result is persisted on the completion header.
	mixedTask, mixedES := createConclusionTestTask(t, d, "mixed completion")
	if _, err := d.SetTaskProofContract(mixedTask.ID, TaskModeProof, 2); err != nil {
		t.Fatal(err)
	}
	mixedIntent, _ := mixedES.AddIntent(map[string]any{"summary": "mixed intent"}, 5, nil, "planner")
	mg1, _ := mixedES.AddGoal(map[string]any{"text": "g1"}, "test")
	mg2, _ := mixedES.AddGoal(map[string]any{"text": "g2"}, "test")
	mf := addObservedFact(t, mixedES, "mixed fact")
	if _, err := d.ProposeGoalConclusion(mixedTask.ID, mg1, GoalOutcomeAchieved, "ok", "planner", []int64{mf}); err != nil {
		t.Fatal(err)
	}
	mneg, err := d.ProposeGoalConclusion(mixedTask.ID, mg2, GoalOutcomeNotAchieved, "neg", "planner", []int64{mf})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReviewGoalConclusion(mixedTask.ID, mneg.ID, true, "operator", "ok"); err != nil {
		t.Fatal(err)
	}
	mdl, err := d.DeclareDeliverable(mixedTask.ID, mixedIntent, "mixed.txt", "worker-1", 5, shaGood)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.VerifyDeliverable(mixedTask.ID, mdl.ID, "operator", shaGood); err != nil {
		t.Fatal(err)
	}
	mixedID, err := d.CreateCompletionManifest(mixedTask.ID, []CompletionFile{{
		SourcePath: "mixed.txt", StoredPath: "snap-mixed.txt", Size: 5, SHA256: shaGood,
		ProducingIntentID: mixedIntent, VerificationStatus: DeliverableVerified,
	}})
	if err != nil {
		t.Fatalf("mixed manifest: %v", err)
	}
	mixedManifest, err := d.GetCompletionManifestByID(mixedID)
	if err != nil || mixedManifest == nil || mixedManifest.Result != "mixed" {
		t.Fatalf("mixed manifest = %+v err=%v", mixedManifest, err)
	}
}

func TestGoalConclusionEvidenceSnapshotPreservesPayload(t *testing.T) {
	d := scratchDB(t)
	task, es := createConclusionTestTask(t, d, "snapshot evidence")
	goalID, _ := es.AddGoal(map[string]any{"text": "snapshot goal"}, "test")
	factID := addObservedFact(t, es, fmt.Sprintf("original evidence %d", task.ID))
	c, err := d.ProposeGoalConclusion(task.ID, goalID, GoalOutcomeAchieved, "proves", "planner", []int64{factID, factID})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Evidence) != 1 {
		t.Fatalf("duplicate evidence ids not deduped: %+v", c.Evidence)
	}
	if !strings.Contains(string(c.Evidence[0].PayloadSnapshot), "original evidence") {
		t.Fatalf("payload snapshot lost content: %s", c.Evidence[0].PayloadSnapshot)
	}
}
