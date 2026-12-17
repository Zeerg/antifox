package db

import "testing"

func lifecycleTaskTestStore(t *testing.T) (*DB, *Task) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	task, err := d.CreateTask("task lifecycle", "task lifecycle", "verify task lifecycle", "", nil, 0)
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
		_ = d.Close()
	})
	return d, task
}

func TestTaskLifecycleValidationWithoutDB(t *testing.T) {
	valid := []string{"running", "paused", "interrupted", "awaiting_acknowledgement", "done", "failed", "timeout"}
	for _, status := range valid {
		if !validTaskTransitionTarget(status) {
			t.Fatalf("status %q should be a valid transition target", status)
		}
	}
	for _, status := range []string{"", "created", "deleted", "bogus"} {
		if validTaskTransitionTarget(status) {
			t.Fatalf("status %q should not be a valid transition target", status)
		}
	}
	var d *DB
	if ok, err := d.TransitionTaskStatus(1, []string{"running"}, "bogus", "", "token"); err == nil || ok {
		t.Fatalf("TransitionTaskStatus invalid target = %v, %v; want error", ok, err)
	}
	if ok, err := d.TransitionTaskStatus(1, nil, "paused", "", "token"); err != nil || ok {
		t.Fatalf("TransitionTaskStatus empty from = %v, %v; want false, nil", ok, err)
	}
}

func TestTaskLifecycleFencingAndHeartbeat(t *testing.T) {
	d, task := lifecycleTaskTestStore(t)
	if task.Status != "created" || task.RunToken != "" || task.StartedAt != nil || task.HeartbeatAt != nil {
		t.Fatalf("new task defaults = %+v", task)
	}

	if ok, err := d.BeginTaskExecution(task.ID, "run-a"); err != nil || !ok {
		t.Fatalf("begin run-a = %v, %v", ok, err)
	}
	got, err := d.GetTask(task.ID)
	if err != nil || got == nil {
		t.Fatalf("get task: %+v, %v", got, err)
	}
	if got.Status != "running" || got.RunToken != "run-a" || got.StartedAt == nil || got.HeartbeatAt == nil {
		t.Fatalf("after begin run-a = %+v", got)
	}
	if got.CompletedAt != nil || got.LifecycleReason != "" {
		t.Fatalf("after begin run-a terminal/reason = %+v", got)
	}
	startedFirst := *got.StartedAt

	// Starting a new execution installs a new fence token but does not move started_at.
	if ok, err := d.BeginTaskExecution(task.ID, "run-b"); err != nil || !ok {
		t.Fatalf("begin run-b = %v, %v", ok, err)
	}
	got, _ = d.GetTask(task.ID)
	if got == nil || got.RunToken != "run-b" || got.StartedAt == nil || !got.StartedAt.Equal(startedFirst) {
		t.Fatalf("after begin run-b = %+v", got)
	}

	if ok, err := d.HeartbeatTask(task.ID, "run-a"); err != nil || ok {
		t.Fatalf("heartbeat stale token = %v, %v; want false, nil", ok, err)
	}
	if ok, err := d.HeartbeatTask(task.ID, "run-b"); err != nil || !ok {
		t.Fatalf("heartbeat current token = %v, %v", ok, err)
	}
	if ok, err := d.TransitionTaskStatus(task.ID, []string{"running"}, "paused", "operator", "run-a"); err != nil || ok {
		t.Fatalf("paused with stale token = %v, %v; want false, nil", ok, err)
	}
	if ok, err := d.TransitionTaskStatus(task.ID, []string{"running"}, "paused", "operator", "run-b"); err != nil || !ok {
		t.Fatalf("paused with current token = %v, %v", ok, err)
	}
	got, _ = d.GetTask(task.ID)
	if got == nil || got.Status != "paused" || got.LifecycleReason != "operator" || got.CompletedAt != nil {
		t.Fatalf("after pause = %+v", got)
	}
	if ok, err := d.HeartbeatTask(task.ID, "run-b"); err != nil || ok {
		t.Fatalf("heartbeat paused task = %v, %v; want false, nil", ok, err)
	}
	if ok, err := d.TransitionTaskStatus(task.ID, []string{"paused"}, "running", "", "run-b"); err != nil || !ok {
		t.Fatalf("resume paused = %v, %v", ok, err)
	}
	if ok, err := d.TransitionTaskStatus(task.ID, []string{"running"}, "awaiting_acknowledgement", "approval", "run-b"); err != nil || !ok {
		t.Fatalf("awaiting ack = %v, %v", ok, err)
	}
	if ok, err := d.TransitionTaskStatus(task.ID, []string{"awaiting_acknowledgement"}, "running", "", "run-b"); err != nil || !ok {
		t.Fatalf("ack resume = %v, %v", ok, err)
	}
	if ok, err := d.MarkTaskInterrupted(task.ID, "run-a", "old"); err != nil || ok {
		t.Fatalf("mark interrupted stale token = %v, %v; want false, nil", ok, err)
	}
	if ok, err := d.MarkTaskInterrupted(task.ID, "run-b", "graceful_shutdown"); err != nil || !ok {
		t.Fatalf("mark interrupted current token = %v, %v", ok, err)
	}
	got, _ = d.GetTask(task.ID)
	if got == nil || got.Status != "interrupted" || got.LifecycleReason != "graceful_shutdown" {
		t.Fatalf("after interrupt = %+v", got)
	}

	// Old token stays fenced after a new execution starts.
	if ok, err := d.BeginTaskExecution(task.ID, "run-c"); err != nil || !ok {
		t.Fatalf("begin run-c = %v, %v", ok, err)
	}
	if ok, err := d.TransitionTaskStatus(task.ID, []string{"running"}, "done", "late", "run-b"); err != nil || ok {
		t.Fatalf("done with old token = %v, %v; want false, nil", ok, err)
	}
	if ok, err := d.TransitionTaskStatus(task.ID, []string{"running"}, "done", "finished", "run-c"); err != nil || !ok {
		t.Fatalf("done with current token = %v, %v", ok, err)
	}
	got, _ = d.GetTask(task.ID)
	if got == nil || got.Status != "done" || got.CompletedAt == nil || got.LifecycleReason != "finished" {
		t.Fatalf("after done = %+v", got)
	}
	if ok, err := d.BeginTaskExecution(task.ID, "run-d"); err != nil || ok {
		t.Fatalf("begin terminal task = %v, %v; want false, nil", ok, err)
	}
}

func TestTaskStatusCheckAllowsNewStatesAndOldRowsRemainValid(t *testing.T) {
	d, task := lifecycleTaskTestStore(t)

	// Status CHECK accepts the new lifecycle states.
	for _, status := range []string{"interrupted", "awaiting_acknowledgement"} {
		if err := d.SetStatus(task.ID, status); err != nil {
			t.Fatalf("SetStatus(%q): %v", status, err)
		}
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	// Still rejects unknown states.
	if _, err := d.Exec(`UPDATE tasks SET status='not_a_status' WHERE id=$1`, task.ID); err == nil {
		t.Fatal("unknown task status was accepted")
	}
	// Legacy SetStatus behavior remains intact (completed_at stamped on terminal, cleared after).
	if err := d.SetStatus(task.ID, "timeout"); err != nil {
		t.Fatal(err)
	}
	got, _ := d.GetTask(task.ID)
	if got == nil || got.Status != "timeout" || got.CompletedAt == nil {
		t.Fatalf("terminal SetStatus = %+v", got)
	}
	if err := d.SetStatus(task.ID, "paused"); err != nil {
		t.Fatal(err)
	}
	got, _ = d.GetTask(task.ID)
	if got == nil || got.Status != "paused" || got.CompletedAt != nil {
		t.Fatalf("non-terminal SetStatus = %+v", got)
	}

	// A row written with only pre-migration columns still loads with defaults.
	expID, err := d.CreateExploration("legacy task", "legacy task")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	var legacyID int64
	if err := d.QueryRow(`INSERT INTO tasks(description, goal, exploration_id, status)
VALUES ('legacy', 'legacy', $1, 'created') RETURNING id`, expID).Scan(&legacyID); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM tasks WHERE id=$1`, legacyID)
	legacy, err := d.GetTask(legacyID)
	if err != nil || legacy == nil {
		t.Fatalf("load legacy task: %+v, %v", legacy, err)
	}
	if legacy.Status != "created" || legacy.RunToken != "" || legacy.LifecycleReason != "" ||
		legacy.StartedAt != nil || legacy.HeartbeatAt != nil {
		t.Fatalf("legacy task defaults = %+v", legacy)
	}
}
