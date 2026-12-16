package server

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"antifox/agent"
	"antifox/db"
)

// newPastDeadlineTask returns a task with a timeout whose absolute deadline has
// already passed, an engine with a planner ready, and a started execution, so
// deadlineCoordinator runs the wrap-up immediately.
func newPastDeadlineTask(t *testing.T, name string) (*Manager, *Engine, *Task) {
	t.Helper()
	m, engine, task := newCompletionTestTask(t, name)
	task.TimeoutSeconds = 60
	engine.deadline.Store(task.ID, time.Now().Add(-time.Minute).Unix())
	engine.UseLLM(agent.NewPlanner(nil, "", m.dir, nil, 0, 0), nil)
	if token := engine.startTaskExecution(task); token == "" {
		t.Fatal("failed to start task execution")
	}
	return m, engine, task
}

func TestRejectedWrapUpConclusionTimesOutPastDeadlineTask(t *testing.T) {
	m, engine, task := newPastDeadlineTask(t, "deadline-reject-not-achieved")
	taskID := taskIntID(t, task)
	goalID, err := task.Store.AddGoal(map[string]any{"text": "reach the admin panel"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	factID := addCompletionTestFact(t, task.Store, "admin panel returned 403 for every probe")

	var proposed *db.GoalConclusion
	plannerCalls := 0
	engine.planOverride = func(ctx context.Context, id int64) (bool, string, error) {
		plannerCalls++
		if proposed == nil {
			c, err := m.pg.ProposeGoalConclusion(id, goalID, db.GoalOutcomeNotAchieved, "every probe was denied", "planner", []int64{factID})
			if err != nil {
				return false, "", err
			}
			proposed = c
		}
		return true, "goal concluded", nil
	}

	engine.deadlineCoordinator(context.Background(), task)
	if proposed == nil {
		t.Fatal("final wrap-up round did not propose the not_achieved conclusion")
	}
	pt, _ := m.pg.GetTask(taskID)
	if pt.Status != "awaiting_acknowledgement" {
		t.Fatalf("status after wrap-up = %q, want awaiting_acknowledgement", pt.Status)
	}

	if _, err := m.pg.ReviewGoalConclusion(taskID, proposed.ID, false, "operator", "probe coverage too thin"); err != nil {
		t.Fatal(err)
	}
	server := &Server{m: m, engine: engine, ctx: context.Background()}
	server.notifyCompletionChanged(taskID)

	pt, _ = m.pg.GetTask(taskID)
	if pt.Status != "timeout" {
		calls := plannerCalls
		engine.performPlannerRound(context.Background(), task, "test")
		t.Fatalf("past-deadline task after rejected conclusion: status=%q reason=%q settling=%v planner rounds run after reject=%d; want terminal timeout",
			pt.Status, pt.LifecycleReason, engine.isSettling(task.ID), plannerCalls-calls)
	}
	if pt.CompletionID != "" {
		t.Fatalf("rejected conclusion produced a completion manifest: %+v", pt)
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil || len(intents) != 0 {
		t.Fatalf("rejection after deadline dispatched intents=%d err=%v", len(intents), err)
	}
}

func TestWrapUpFinalizationErrorRetriesThenTimesOut(t *testing.T) {
	prevDelay := settleFinalizeRetryDelay
	settleFinalizeRetryDelay = 10 * time.Millisecond
	t.Cleanup(func() { settleFinalizeRetryDelay = prevDelay })

	m, engine, task := newPastDeadlineTask(t, "deadline-finalize-error")
	taskID := taskIntID(t, task)
	if ok, err := m.pg.SetTaskProofContract(taskID, db.TaskModeProof, 3); err != nil || !ok {
		t.Fatalf("set proof contract: %v %v", ok, err)
	}
	approveGoalAchieved(t, m, task, "deliver report")
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "produce report"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	original := []byte("verified report\n")
	dl, sha, _ := declareCompletionTestDeliverable(t, m, task, intentID, "deliverables/report.md", original)
	if ok, err := m.pg.VerifyDeliverable(taskID, dl.ID, "operator", sha); err != nil || !ok {
		t.Fatalf("verify deliverable: %v %v", ok, err)
	}
	full := filepath.Join(agent.RunDir(m.dir, taskID, intentID), "deliverables", "report.md")
	if err := os.WriteFile(full, []byte("changed after verification\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	engine.planOverride = func(ctx context.Context, id int64) (bool, string, error) {
		return true, "report delivered", nil
	}

	engine.deadlineCoordinator(context.Background(), task)
	pt, _ := m.pg.GetTask(taskID)
	if pt.Status != "timeout" || pt.LifecycleReason != "completion_failed" {
		t.Fatalf("past-deadline task after failing finalization: status=%q reason=%q settling=%v; want timeout/completion_failed",
			pt.Status, pt.LifecycleReason, engine.isSettling(task.ID))
	}
	if pt.CompletionID != "" {
		t.Fatalf("failing finalization produced a manifest: %+v", pt)
	}

	// The timeout stays completable: once the source matches its verified hash
	// again, an operator-triggered re-evaluation finalizes the task.
	if err := os.WriteFile(full, original, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := engine.ReevaluateCompletion(context.Background(), taskID); err != nil {
		t.Fatal(err)
	}
	pt, _ = m.pg.GetTask(taskID)
	if pt.Status != "done" || pt.CompletionID == "" {
		t.Fatalf("re-evaluation after restoring source = %+v, want done with manifest", pt)
	}
}

func TestApprovedWrapUpConclusionWithFailingFinalizationTimesOut(t *testing.T) {
	m, engine, task := newPastDeadlineTask(t, "deadline-approve-finalize-error")
	taskID := taskIntID(t, task)
	if ok, err := m.pg.SetTaskProofContract(taskID, db.TaskModeProof, 3); err != nil || !ok {
		t.Fatalf("set proof contract: %v %v", ok, err)
	}
	goalID, err := task.Store.AddGoal(map[string]any{"text": "reach the admin panel"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	factID := addCompletionTestFact(t, task.Store, "admin panel returned 403 for every probe")
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "produce report"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	original := []byte("verified report\n")
	dl, sha, _ := declareCompletionTestDeliverable(t, m, task, intentID, "deliverables/report.md", original)
	if ok, err := m.pg.VerifyDeliverable(taskID, dl.ID, "operator", sha); err != nil || !ok {
		t.Fatalf("verify deliverable: %v %v", ok, err)
	}
	full := filepath.Join(agent.RunDir(m.dir, taskID, intentID), "deliverables", "report.md")
	if err := os.WriteFile(full, []byte("changed after verification\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var proposed *db.GoalConclusion
	engine.planOverride = func(ctx context.Context, id int64) (bool, string, error) {
		c, err := m.pg.ProposeGoalConclusion(id, goalID, db.GoalOutcomeNotAchieved, "every probe was denied", "planner", []int64{factID})
		proposed = c
		return true, "goal concluded", err
	}

	engine.deadlineCoordinator(context.Background(), task)
	if pt, _ := m.pg.GetTask(taskID); pt.Status != "awaiting_acknowledgement" {
		t.Fatalf("status after wrap-up = %q, want awaiting_acknowledgement", pt.Status)
	}
	if _, err := m.pg.ReviewGoalConclusion(taskID, proposed.ID, true, "operator", "denial confirmed"); err != nil {
		t.Fatal(err)
	}
	if err := engine.ReevaluateCompletion(context.Background(), taskID); err == nil {
		t.Fatal("re-evaluation with a changed verified source succeeded")
	}
	pt, _ := m.pg.GetTask(taskID)
	if pt.Status != "timeout" || pt.LifecycleReason != "completion_failed" || pt.CompletionID != "" {
		t.Fatalf("past-deadline task after failing re-evaluation: status=%q reason=%q completion=%q; want timeout/completion_failed",
			pt.Status, pt.LifecycleReason, pt.CompletionID)
	}
}

// waitFor polls cond until it holds or the timeout passes.
func waitFor(timeout time.Duration, cond func() bool) bool {
	for stop := time.Now().Add(timeout); time.Now().Before(stop); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return true
		}
	}
	return cond()
}

func TestRerunAfterWrapUpTimeoutPlansAndTimesOutAgain(t *testing.T) {
	m, engine, task := newCompletionTestTask(t, "deadline-rerun")
	taskID := taskIntID(t, task)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	task.TimeoutSeconds = 1
	engine.debounce = 10 * time.Millisecond
	engine.UseLLM(agent.NewPlanner(nil, "", m.dir, nil, 0, 0), nil)
	var calls atomic.Int64
	engine.planOverride = func(ctx context.Context, id int64) (bool, string, error) {
		calls.Add(1)
		return false, "", nil
	}
	status := func() *db.Task {
		pt, _ := m.pg.GetTask(taskID)
		return pt
	}

	engine.Run(ctx, task)
	if !waitFor(10*time.Second, func() bool { return status().Status == "timeout" }) {
		t.Fatalf("first run did not time out: %+v", status())
	}
	firstDeadline := status().DeadlineAt

	if err := m.ReactivateTask(task.ID); err != nil {
		t.Fatal(err)
	}
	before := calls.Load()
	engine.Rerun(ctx, task)
	if !waitFor(5*time.Second, func() bool { return calls.Load() > before }) {
		t.Fatalf("rerun task ran no planner round: settling=%v status=%q", engine.isSettling(task.ID), status().Status)
	}
	if engine.isSettling(task.ID) {
		t.Fatal("rerun task is still settling, so workers cannot claim intents")
	}
	if !waitFor(10*time.Second, func() bool { return status().Status == "timeout" }) {
		pt := status()
		t.Fatalf("rerun task did not time out at its new deadline: status=%q deadline=%v", pt.Status, pt.DeadlineAt)
	}
	if pt := status(); pt.DeadlineAt == nil || firstDeadline == nil || !pt.DeadlineAt.After(*firstDeadline) {
		t.Fatalf("rerun deadline %v is not later than the first deadline %v", pt.DeadlineAt, firstDeadline)
	}
}
