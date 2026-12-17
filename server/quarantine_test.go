package server

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
)

func TestQuarantineTaskDeduplicatesUntilResume(t *testing.T) {
	e := NewEngine(&Manager{})
	task := &Task{ID: "task-quarantine", notify: make(chan struct{}, 1)}
	if !e.quarantineTask(task, "host escape") {
		t.Fatal("first quarantine did not transition")
	}
	if e.quarantineTask(task, "duplicate critical signal") {
		t.Fatal("duplicate quarantine performed another pause/persist/activity transition")
	}
	if !e.IsPaused(task.ID) || !task.isPaused() {
		t.Fatalf("quarantine state mismatch: engine=%v task=%v", e.IsPaused(task.ID), task.isPaused())
	}
	e.Resume(task)
	if e.IsPaused(task.ID) || task.isPaused() {
		t.Fatalf("resume state mismatch: engine=%v task=%v", e.IsPaused(task.ID), task.isPaused())
	}
	if !e.quarantineTask(task, "new episode") {
		t.Fatal("resume did not permit a new quarantine episode")
	}
}

func TestTaskMarshalJSONSynchronizesPauseAndHeartbeat(t *testing.T) {
	task := &Task{}
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(3)
		go func(paused bool) {
			defer wg.Done()
			task.setPaused(paused)
		}(i%2 == 0)
		go func(seconds int) {
			defer wg.Done()
			task.setHeartbeatSeconds(seconds)
		}(60 + i)
		go func() {
			defer wg.Done()
			if _, err := json.Marshal(task); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	task.setPaused(true)
	task.setHeartbeatSeconds(120)
	raw, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	var state struct {
		Paused               bool `json:"paused"`
		PlanHeartbeatSeconds int  `json:"plan_heartbeat_seconds"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if !state.Paused || state.PlanHeartbeatSeconds != 120 {
		t.Fatalf("JSON used stale unsynchronized state: %+v", state)
	}
}

func TestQuarantineConcurrentSignalsPerformOneTransition(t *testing.T) {
	e := NewEngine(&Manager{})
	task := &Task{ID: "task-concurrent", notify: make(chan struct{}, 1)}
	const callers = 32
	var transitions atomic.Int32
	var wg sync.WaitGroup
	wg.Add(callers)
	for i := 0; i < callers; i++ {
		go func() {
			defer wg.Done()
			if e.quarantineTask(task, "concurrent critical signal") {
				transitions.Add(1)
			}
			if got := task.isPaused(); !got {
				t.Error("task paused state read was not synchronized")
			}
		}()
	}
	wg.Wait()
	if transitions.Load() != 1 {
		t.Fatalf("quarantine transitions=%d, want 1", transitions.Load())
	}
	if !e.IsPaused(task.ID) || !task.isPaused() {
		t.Fatalf("concurrent quarantine state mismatch: engine=%v task=%v", e.IsPaused(task.ID), task.isPaused())
	}
}
