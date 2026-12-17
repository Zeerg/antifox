package server

import (
	"context"
	"testing"
	"time"

	"antifox/agent"
)

func TestTaskCancellationCarriesNamedCauses(t *testing.T) {
	engine := NewEngine(&Manager{})
	execCtx := engine.execContextFor(context.Background(), "task-1")
	engine.Pause("task-1")
	code, _, _, ok := agent.AbortReason(execCtx)
	if !ok || code != "paused_by_user" {
		t.Fatalf("task pause cause = %q, ok=%v", code, ok)
	}
	blocked := engine.execContextFor(context.Background(), "task-1")
	code, _, _, ok = agent.AbortReason(blocked)
	if !ok || code != "paused_race_guard" {
		t.Fatalf("claim/pause race cause = %q, ok=%v", code, ok)
	}
}

func TestControlWorkWaitsForFinalPausedWrite(t *testing.T) {
	manager, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer manager.Close()
	task, err := manager.CreateTask("intent control", "intent control", "verify write fence", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.DeleteTask(task.ID)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "pause me"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := task.Store.ClaimIntent(intentID, "work#1")
	if err != nil || !claimed {
		t.Fatalf("claim = %v, err=%v", claimed, err)
	}

	engine := NewEngine(manager)
	_, cancelWork := context.WithCancelCause(context.Background())
	defer cancelWork(nil)
	engine.registerWork(intentID, cancelWork)
	controlResult := make(chan error, 1)
	go func() { controlResult <- engine.ControlWork(context.Background(), intentID, "pause") }()

	deadline := time.Now().Add(2 * time.Second)
	for {
		engine.workMu.Lock()
		action := engine.work[intentID].action
		engine.workMu.Unlock()
		if action == "pause" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pause action was not registered")
		}
		time.Sleep(time.Millisecond)
	}
	if err := engine.ControlWork(context.Background(), intentID, "cancel"); err == nil {
		t.Fatal("concurrent pause/cancel should conflict rather than overwrite the action")
	}

	action, complete := engine.detachWork(intentID)
	if action != "pause" {
		t.Fatalf("detached action = %q, want pause", action)
	}
	if err := transitionIntentState(task.Store, intentID, "running", "paused"); err != nil {
		t.Fatal(err)
	}
	complete(nil)
	select {
	case err := <-controlResult:
		if err != nil {
			t.Fatalf("ControlWork: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ControlWork returned before the final lifecycle write")
	}
	node, _ := task.Store.GetNode(intentID)
	if node.State != "paused" {
		t.Fatalf("state after control = %s, want paused", node.State)
	}
}

func TestSteerAfterDetachLeavesNoStaleMessage(t *testing.T) {
	e := &Engine{
		work:     map[int64]*workExecution{},
		steerBox: map[int64][]string{},
	}
	const intentID = int64(42)
	e.work[intentID] = &workExecution{
		cancel: func(error) {},
		done:   make(chan error, 1),
	}
	_, complete := e.detachWork(intentID)
	complete(nil)
	if err := e.SteerWork(intentID, "late steering"); err == nil {
		t.Fatal("steering a detached worker succeeded")
	}
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	if len(e.steerBox[intentID]) != 0 {
		t.Fatalf("stale steering message remained: %v", e.steerBox[intentID])
	}
}
