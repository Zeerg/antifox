package server

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"antifox/agent"
	"antifox/db"
)

func durableTestManager(t *testing.T) (*Manager, *Task) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("durable test", "durable test", "verify durable execution", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.DeleteTask(task.ID) })
	return m, task
}

func TestEngineInstanceIDAndShutdownCauseWithoutDB(t *testing.T) {
	e1, e2 := NewEngine(&Manager{}), NewEngine(&Manager{})
	id1, id2 := e1.instanceIDValue(), e2.instanceIDValue()
	if id1 == "" || id2 == "" || id1 == id2 || !strings.HasPrefix(id1, "antifox-") {
		t.Fatalf("instance ids = %q, %q; want distinct random values", id1, id2)
	}
	execCtx := e1.execContextFor(context.Background(), "task-shutdown")
	e1.Shutdown(context.Background())
	if !e1.isShuttingDown() {
		t.Fatal("Shutdown did not set shuttingDown")
	}
	code, _, _, ok := agent.AbortReason(execCtx)
	if !ok || code != "shutdown" {
		t.Fatalf("exec context cause = %q ok=%v, want shutdown", code, ok)
	}
	blocked := e1.execContextFor(context.Background(), "task-shutdown")
	code, _, _, ok = agent.AbortReason(blocked)
	if !ok || code != "shutdown" {
		t.Fatalf("post-shutdown exec context cause = %q ok=%v, want shutdown", code, ok)
	}
}

func TestShutdownRequeuesRunningIntentsAndPersistsInterruptedTask(t *testing.T) {
	m, task := durableTestManager(t)
	engine := NewEngine(m)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "shutdown target"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	run, ok, err := task.Store.ClaimIntentRun(intentID, "work#1", engine.instanceIDValue(), time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim = %+v, %v, %v", run, ok, err)
	}
	if tok := engine.startTaskExecution(task); tok == "" {
		t.Fatal("startTaskExecution did not install a token")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	engine.Shutdown(ctx)

	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("get intent: %v, %v", node, err)
	}
	if node.State != "open" {
		t.Fatalf("intent state after shutdown = %q, want open (not blocked)", node.State)
	}
	var state, endCode string
	if err := m.pg.QueryRow(`SELECT state, end_code FROM intent_runs WHERE id=$1`, run.ID).Scan(&state, &endCode); err != nil {
		t.Fatal(err)
	}
	if state != db.IntentRunInterrupted || endCode != "shutdown" {
		t.Fatalf("run after shutdown = %q/%q, want interrupted/shutdown", state, endCode)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := m.pg.GetTask(taskID)
	if err != nil || pt == nil {
		t.Fatalf("get task: %+v, %v", pt, err)
	}
	if pt.Status != "interrupted" || pt.LifecycleReason != "shutdown" {
		t.Fatalf("task lifecycle after shutdown = %q/%q, want interrupted/shutdown", pt.Status, pt.LifecycleReason)
	}
}

func TestStaleIntentRunCannotSettleNewerRun(t *testing.T) {
	m, task := durableTestManager(t)
	m.mu.Lock()
	m.active = ""
	m.mu.Unlock()
	engine := NewEngine(m)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "stale settlement"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	stale, ok, err := task.Store.ClaimIntentRun(intentID, "old-worker", engine.instanceIDValue(), time.Minute)
	if err != nil || !ok {
		t.Fatalf("stale claim = %+v, %v, %v", stale, ok, err)
	}
	if _, err := m.pg.Exec(`UPDATE intent_runs SET lease_expires_at=now()-interval '1 second' WHERE id=$1`, stale.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.RecoverExpiredRuns(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	fresh, ok, err := task.Store.ClaimIntentRun(intentID, "new-worker", "another-instance", time.Minute)
	if err != nil || !ok {
		t.Fatalf("fresh claim = %+v, %v, %v", fresh, ok, err)
	}

	err = settleIntentRunState(task.Store, stale, intentID, "running", "done", db.IntentRunFinished, "done")
	if !errors.Is(err, errIntentRunFenced) {
		t.Fatalf("stale settlement error = %v, want errIntentRunFenced", err)
	}
	node, _ := task.Store.GetNode(intentID)
	if node == nil || node.State != "running" {
		t.Fatalf("stale run mutated newer intent state: %+v", node)
	}
	var freshState string
	if err := m.pg.QueryRow(`SELECT state FROM intent_runs WHERE id=$1`, fresh.ID).Scan(&freshState); err != nil {
		t.Fatal(err)
	}
	if freshState != db.IntentRunRunning {
		t.Fatalf("fresh run state = %q, want running", freshState)
	}
	if err := settleIntentRunState(task.Store, fresh, intentID, "running", "done", db.IntentRunFinished, "done"); err != nil {
		t.Fatalf("fresh settlement failed: %v", err)
	}
	node, _ = task.Store.GetNode(intentID)
	if node == nil || node.State != "done" {
		t.Fatalf("fresh settlement did not persist done: %+v", node)
	}
}

func TestSettleIntentRunStateIsAtomicAndStaleRunCannotSettle(t *testing.T) {
	m, task := durableTestManager(t)
	m.mu.Lock()
	m.active = ""
	m.mu.Unlock()
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "atomic settlement"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	run, ok, err := task.Store.ClaimIntentRun(intentID, "worker", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim = %+v, %v, %v", run, ok, err)
	}
	// Move the node out from under the run without touching the journal; the
	// atomic settlement must roll back the journal update rather than leaving a
	// finished run whose intent was never transitioned.
	changed, err := task.Store.CompareAndSetIntentState(intentID, "running", "paused")
	if err != nil || !changed {
		t.Fatalf("pause node = %v, %v", changed, err)
	}
	if err := settleIntentRunState(task.Store, run, intentID, "running", "done", db.IntentRunFinished, "done"); !errors.Is(err, errIntentRunFenced) {
		t.Fatalf("settlement error = %v, want errIntentRunFenced", err)
	}
	var runState, endCode string
	if err := m.pg.QueryRow(`SELECT state, COALESCE(end_code,'') FROM intent_runs WHERE id=$1`, run.ID).Scan(&runState, &endCode); err != nil {
		t.Fatal(err)
	}
	if runState != db.IntentRunRunning || endCode != "" {
		t.Fatalf("failed atomic settlement mutated journal: state=%q code=%q", runState, endCode)
	}
	node, _ := task.Store.GetNode(intentID)
	if node == nil || node.State != "paused" {
		t.Fatalf("failed atomic settlement mutated intent: %+v", node)
	}
	if stopCancelledIntentRun(task, node, run, "planner kill_work", "killed_by_planner") {
		t.Fatal("stop cancellation settled a run whose intent is not running")
	}
	if err := m.pg.QueryRow(`SELECT state, COALESCE(end_code,'') FROM intent_runs WHERE id=$1`, run.ID).Scan(&runState, &endCode); err != nil {
		t.Fatal(err)
	}
	if runState != db.IntentRunRunning || endCode != "" {
		t.Fatalf("failed stop cancellation mutated journal: state=%q code=%q", runState, endCode)
	}

	// The successful stop path settles both rows atomically.
	stopIntent, err := task.Store.AddIntent(map[string]any{"summary": "stop settlement"}, 4, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	stopRun, ok, err := task.Store.ClaimIntentRun(stopIntent, "worker", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim stop = %+v, %v, %v", stopRun, ok, err)
	}
	stopNode, _ := task.Store.GetNode(stopIntent)
	if !stopCancelledIntentRun(task, stopNode, stopRun, "planner kill_work", "killed_by_planner") {
		t.Fatal("stop cancellation did not settle running intent")
	}
	if err := m.pg.QueryRow(`SELECT state, end_code FROM intent_runs WHERE id=$1`, stopRun.ID).Scan(&runState, &endCode); err != nil {
		t.Fatal(err)
	}
	if runState != db.IntentRunInterrupted || endCode != "killed_by_planner" {
		t.Fatalf("stop run = %q/%q, want interrupted/killed_by_planner", runState, endCode)
	}
	stopNode, _ = task.Store.GetNode(stopIntent)
	if stopNode == nil || stopNode.State != "stopped" {
		t.Fatalf("stop intent = %+v, want stopped", stopNode)
	}
}

func TestBootRecoveryRequeuesLegacyOrphanIntentAndNudges(t *testing.T) {
	m, task := durableTestManager(t)
	engine := NewEngine(m)
	legacyID, err := task.Store.AddIntent(map[string]any{"summary": "legacy running without journal"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE exploration_nodes
SET state='running', owner='legacy-worker', attempt_count=1,
    started_at=now()-interval '1 hour', last_activity_at=now()-interval '1 hour'
WHERE id=$1`, legacyID); err != nil {
		t.Fatal(err)
	}
	liveID, err := task.Store.AddIntent(map[string]any{"summary": "live leased run"}, 4, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	liveRun, ok, err := task.Store.ClaimIntentRun(liveID, "live-worker", "live-instance", 10*time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim live = %+v, %v, %v", liveRun, ok, err)
	}
	engine.started.Store(task.ID, true)
	for {
		select {
		case <-task.notify:
		default:
			goto drained
		}
	}
drained:
	if _, err := engine.RecoverExpiredRuns(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	legacyNode, _ := task.Store.GetNode(legacyID)
	if legacyNode == nil || legacyNode.State != "open" {
		t.Fatalf("legacy orphan intent not requeued: %+v", legacyNode)
	}
	liveNode, _ := task.Store.GetNode(liveID)
	if liveNode == nil || liveNode.State != "running" {
		t.Fatalf("live leased intent changed: %+v", liveNode)
	}
	var liveState string
	if err := m.pg.QueryRow(`SELECT state FROM intent_runs WHERE id=$1`, liveRun.ID).Scan(&liveState); err != nil {
		t.Fatal(err)
	}
	if liveState != db.IntentRunRunning {
		t.Fatalf("live run state = %q, want running", liveState)
	}
	select {
	case <-task.notify:
	case <-time.After(time.Second):
		t.Fatal("recovery did not nudge the runnable task")
	}
}

func TestPeriodicRecoveryRequeuesLegacyOrphanIntentAndNudges(t *testing.T) {
	m, task := durableTestManager(t)
	engine := NewEngine(m)
	oldInterval := expiredRunRecoveryInterval
	expiredRunRecoveryInterval = 20 * time.Millisecond
	t.Cleanup(func() { expiredRunRecoveryInterval = oldInterval })

	legacyID, err := task.Store.AddIntent(map[string]any{"summary": "legacy periodic orphan"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE exploration_nodes
SET state='running', owner='legacy-worker', attempt_count=1,
    started_at=now()-interval '1 hour', last_activity_at=now()-interval '1 hour'
WHERE id=$1`, legacyID); err != nil {
		t.Fatal(err)
	}
	liveID, err := task.Store.AddIntent(map[string]any{"summary": "live periodic lease"}, 4, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	liveRun, ok, err := task.Store.ClaimIntentRun(liveID, "live-worker", "live-instance", 10*time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim live = %+v, %v, %v", liveRun, ok, err)
	}
	engine.started.Store(task.ID, true)
	for {
		select {
		case <-task.notify:
		default:
			goto drained
		}
	}
drained:
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	engine.startRecoveryLoop(ctx)

	deadline := time.Now().Add(2 * time.Second)
	for {
		node, err := task.Store.GetNode(legacyID)
		if err != nil {
			t.Fatal(err)
		}
		if node != nil && node.State == "open" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("periodic recovery did not requeue legacy orphan: %+v", node)
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-task.notify:
	case <-time.After(time.Second):
		t.Fatal("periodic recovery did not nudge the runnable task")
	}
	liveNode, _ := task.Store.GetNode(liveID)
	if liveNode == nil || liveNode.State != "running" {
		t.Fatalf("periodic recovery changed live leased intent: %+v", liveNode)
	}
	var liveState string
	if err := m.pg.QueryRow(`SELECT state FROM intent_runs WHERE id=$1`, liveRun.ID).Scan(&liveState); err != nil {
		t.Fatal(err)
	}
	if liveState != db.IntentRunRunning {
		t.Fatalf("live run state after periodic recovery = %q, want running", liveState)
	}
}

func TestBootRecoveryIgnoresUnexpiredLeasesAndPreservesPaused(t *testing.T) {
	m, task := durableTestManager(t)
	m.mu.Lock()
	m.active = ""
	m.mu.Unlock()
	engine := NewEngine(m)
	expiredID, err := task.Store.AddIntent(map[string]any{"summary": "expired lease"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	liveID, err := task.Store.AddIntent(map[string]any{"summary": "live lease"}, 4, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	expired, ok, err := task.Store.ClaimIntentRun(expiredID, "dead-worker", "dead-instance", time.Minute)
	if err != nil || !ok {
		t.Fatalf("expired claim = %+v, %v, %v", expired, ok, err)
	}
	live, ok, err := task.Store.ClaimIntentRun(liveID, "live-worker", "live-instance", 10*time.Minute)
	if err != nil || !ok {
		t.Fatalf("live claim = %+v, %v, %v", live, ok, err)
	}
	if _, err := m.pg.Exec(`UPDATE intent_runs SET lease_expires_at=now()-interval '1 second' WHERE id=$1`, expired.ID); err != nil {
		t.Fatal(err)
	}

	recovered, err := engine.RecoverExpiredRuns(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 1 || recovered[0].ID != expired.ID {
		t.Fatalf("recovered runs = %+v, want only expired #%d", recovered, expired.ID)
	}
	expiredNode, _ := task.Store.GetNode(expiredID)
	liveNode, _ := task.Store.GetNode(liveID)
	if expiredNode == nil || expiredNode.State != "open" {
		t.Fatalf("expired intent not requeued: %+v", expiredNode)
	}
	if liveNode == nil || liveNode.State != "running" {
		t.Fatalf("unexpired lease intent was changed: %+v", liveNode)
	}
	var liveState string
	if err := m.pg.QueryRow(`SELECT state FROM intent_runs WHERE id=$1`, live.ID).Scan(&liveState); err != nil {
		t.Fatal(err)
	}
	if liveState != db.IntentRunRunning {
		t.Fatalf("unexpired run state = %q, want running", liveState)
	}

	// Paused tasks are never reactivated by recovery, but expired runs are still
	// requeued in the journal so resuming can claim them safely.
	pausedID, err := task.Store.AddIntent(map[string]any{"summary": "paused task run"}, 3, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	pausedRun, ok, err := task.Store.ClaimIntentRun(pausedID, "worker", "instance", time.Minute)
	if err != nil || !ok {
		t.Fatalf("paused claim = %+v, %v, %v", pausedRun, ok, err)
	}
	if _, err := m.pg.Exec(`UPDATE intent_runs SET lease_expires_at=now()-interval '1 second' WHERE id=$1`, pausedRun.ID); err != nil {
		t.Fatal(err)
	}
	engine.Pause(task.ID)
	if _, err := engine.RecoverExpiredRuns(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	gotPaused, _ := task.Store.GetNode(pausedID)
	if gotPaused == nil || gotPaused.State != "open" {
		t.Fatalf("paused task expired run not safely requeued: %+v", gotPaused)
	}
	if !engine.IsPaused(task.ID) {
		t.Fatal("recovery cleared paused state")
	}
}

func TestEngineTaskTokenFencingAndHeartbeat(t *testing.T) {
	m, task := durableTestManager(t)
	engine := NewEngine(m)
	token1 := engine.startTaskExecution(task)
	if token1 == "" {
		t.Fatal("first startTaskExecution returned empty token")
	}
	if ok, err := m.HeartbeatTaskRun(task.ID, token1); err != nil || !ok {
		t.Fatalf("heartbeat current token = %v, %v", ok, err)
	}
	token2 := engine.startTaskExecution(task)
	if token2 == "" || token2 == token1 {
		t.Fatalf("second token = %q, want fresh distinct token", token2)
	}
	if ok, err := m.HeartbeatTaskRun(task.ID, token1); err != nil || ok {
		t.Fatalf("heartbeat stale token = %v, %v; want false, nil", ok, err)
	}
	if ok, err := m.HeartbeatTaskRun(task.ID, token2); err != nil || !ok {
		t.Fatalf("heartbeat fresh token = %v, %v", ok, err)
	}
	if ok, err := m.TransitionTaskRun(task.ID, []string{"running"}, "paused", "stale", token1); err != nil || ok {
		t.Fatalf("stale token transition = %v, %v; want false, nil", ok, err)
	}
	if ok, err := m.TransitionTaskRun(task.ID, []string{"running"}, "paused", "test", token2); err != nil || !ok {
		t.Fatalf("fresh token transition = %v, %v", ok, err)
	}
	if ok, err := m.HeartbeatTaskRun(task.ID, token2); err != nil || ok {
		t.Fatalf("heartbeat paused task = %v, %v; want false, nil", ok, err)
	}

	// The active intent heartbeat renews the run lease and task heartbeat.
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "heartbeat target"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	// Resume a fresh execution token so the task is running again.
	if tok := engine.startTaskExecution(task); tok == "" {
		t.Fatal("resume-like startTaskExecution failed")
	}
	run, ok, err := task.Store.ClaimIntentRun(intentID, "work#1", engine.instanceIDValue(), 10*time.Second)
	if err != nil || !ok {
		t.Fatalf("claim heartbeat intent = %+v, %v, %v", run, ok, err)
	}
	if _, err := m.pg.Exec(`UPDATE intent_runs SET lease_expires_at=now()+interval '30 seconds' WHERE id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	var base time.Time
	if err := m.pg.QueryRow(`SELECT lease_expires_at FROM intent_runs WHERE id=$1`, run.ID).Scan(&base); err != nil {
		t.Fatal(err)
	}
	engine.hbInterval = 15 * time.Millisecond
	hbCtx, hbCancel := context.WithCancelCause(context.Background())
	_, cancelWork := context.WithCancelCause(context.Background())
	defer cancelWork(nil)
	stop := engine.startIntentHeartbeat(hbCtx, task, run, cancelWork)
	deadline := time.Now().Add(2 * time.Second)
	for {
		var got time.Time
		if err := m.pg.QueryRow(`SELECT lease_expires_at FROM intent_runs WHERE id=$1`, run.ID).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got.After(base.Add(30 * time.Second)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("heartbeat did not renew intent run lease: base=%v got=%v", base, got)
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	hbCancel(nil)
}
