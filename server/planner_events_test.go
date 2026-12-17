package server

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"antifox/agent"
	"antifox/db"
	actool "antifox/engine/tool"
)

func TestNotifyFindingWakesPlannerWithDelta(t *testing.T) {
	task := &Task{notify: make(chan struct{}, 1)}
	task.NotifyFinding(42, "confirmed exposure")
	select {
	case <-task.notify:
	case <-time.After(time.Second):
		t.Fatal("finding notification did not wake planner")
	}
	events := task.drainTriggers()
	if len(events) != 1 || events[0].Kind != agent.TriggerFinding || events[0].IntentID != 42 || events[0].Detail != "confirmed exposure" {
		t.Fatalf("unexpected finding trigger: %+v", events)
	}
	if remaining := task.drainTriggers(); len(remaining) != 0 {
		t.Fatalf("drainTriggers should consume deltas: %+v", remaining)
	}
}

func taskWithHeartbeat(seconds int) *Task {
	task := &Task{}
	task.setHeartbeatSeconds(seconds)
	return task
}

func TestPlannerHeartbeatConfiguration(t *testing.T) {
	if got := plannerHeartbeatInterval(&Task{}); got != 0 {
		t.Fatalf("heartbeat should be disabled by default, got %v", got)
	}
	if got := plannerHeartbeatInterval(taskWithHeartbeat(-1)); got != 0 {
		t.Fatalf("negative heartbeat should be disabled, got %v", got)
	}
	if got := plannerHeartbeatInterval(taskWithHeartbeat(1)); got != time.Duration(db.MinPlanHeartbeatSeconds)*time.Second {
		t.Fatalf("short heartbeat should use safety floor, got %v", got)
	}
	if got := plannerHeartbeatInterval(taskWithHeartbeat(900)); got != 15*time.Minute {
		t.Fatalf("configured heartbeat not honored: %v", got)
	}
}

func TestHeartbeatConcurrentReconfiguration(t *testing.T) {
	task := taskWithHeartbeat(0)
	const iterations = 500
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for index := 0; index < iterations; index++ {
			task.setHeartbeatSeconds(index % 3 * 60)
		}
	}()
	go func() {
		defer wg.Done()
		for index := 0; index < iterations; index++ {
			interval := plannerHeartbeatInterval(task)
			if interval != 0 && interval != time.Minute && interval != 2*time.Minute {
				t.Errorf("invalid heartbeat interval during reconfiguration: %v", interval)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for index := 0; index < iterations; index++ {
			payload, err := json.Marshal(task)
			if err != nil {
				t.Errorf("marshal task during heartbeat reconfiguration: %v", err)
				return
			}
			var dto map[string]any
			if err := json.Unmarshal(payload, &dto); err != nil {
				t.Errorf("decode task DTO: %v", err)
				return
			}
			if _, ok := dto["plan_heartbeat_seconds"]; !ok {
				t.Error("task DTO lost plan_heartbeat_seconds")
				return
			}
		}
	}()
	wg.Wait()
}

func TestGoalCreationEmitsRichTrigger(t *testing.T) {
	manager, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer manager.Close()
	task, err := manager.CreateTask("goal trigger", "goal trigger", "verify rich goal events", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.DeleteTask(task.ID)
	server := &Server{m: manager}
	server.createGoals(context.Background(), task, nil)
	events := task.drainTriggers()
	if len(events) != 1 || events[0].Kind != agent.TriggerGoal {
		t.Fatalf("goal creation should emit one rich goal event: %+v", events)
	}
	if len(events[0].Goals) != 1 || events[0].Goals[0] != "verify rich goal events" {
		t.Fatalf("unexpected goal delta: %+v", events[0])
	}
	select {
	case <-task.notify:
	default:
		t.Fatal("goal event did not wake planner")
	}
}

func TestDelegatedHumanHintsEmitOneRichBatch(t *testing.T) {
	manager, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer manager.Close()
	task, err := manager.CreateTask("hint trigger", "hint trigger", "verify rich hint events", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.DeleteTask(task.ID)
	server := &Server{m: manager}
	input := []byte(`{"task_id":"` + task.ID + `","hints":[{"text":"focus auth"},{"text":"then review exposure"}]}`)
	result, err := server.delegateToTask(context.Background(), input, func(tools *agent.ToolSet) actool.CoreTool {
		return tools.AddHintTool()
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(result.Flatten(), "error") {
		t.Fatalf("hint delegation failed: %s", result.Flatten())
	}
	events := task.drainTriggers()
	if len(events) != 1 || events[0].Kind != agent.TriggerHint {
		t.Fatalf("hint batch should emit one rich event: %+v", events)
	}
	if len(events[0].Hints) != 2 || events[0].Hints[0] != "focus auth" || events[0].Hints[1] != "then review exposure" {
		t.Fatalf("unexpected hint delta: %+v", events[0])
	}
	select {
	case <-task.notify:
	default:
		t.Fatal("hint event did not wake planner")
	}
}

func TestWorkerCancellationEmitsRichTrigger(t *testing.T) {
	manager, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer manager.Close()
	task, err := manager.CreateTask("cancel trigger", "cancel trigger", "verify rich cancellation", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.DeleteTask(task.ID)
	intent, err := task.Store.AddIntent(map[string]any{"summary": "run cancellation target"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	node, _ := task.Store.GetNode(intent)
	stopCancelledIntent(task, node, "planner kill_work")
	events := task.drainTriggers()
	if len(events) != 1 || events[0].Kind != agent.TriggerCancelled {
		t.Fatalf("cancellation should emit one rich event: %+v", events)
	}
	if events[0].IntentID != intent || events[0].Summary != "run cancellation target" || events[0].Detail != "planner kill_work" {
		t.Fatalf("unexpected cancellation delta: %+v", events[0])
	}
	node, _ = task.Store.GetNode(intent)
	if node.State != "stopped" {
		t.Fatalf("cancellation changed existing stopped-state behavior: %s", node.State)
	}
	select {
	case <-task.notify:
	default:
		t.Fatal("cancellation event did not wake planner")
	}
}
