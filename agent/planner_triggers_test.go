package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"antifox/db"
)

func TestTerminalIntentsExposeContinuationEligibility(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{"summary": "provider interrupted"})
	nodes := []*db.Node{{ID: 7, State: "blocked", Payload: payload}, {ID: 8, State: "exhausted", Payload: payload}, {ID: 9, State: "done", Payload: payload}}
	compact := compactIntents(nodes, nil, nil)
	for _, index := range []int{0, 1} {
		if eligible, _ := compact[index]["continuation_eligible"].(bool); !eligible {
			t.Fatalf("state %s should be continuation eligible: %+v", nodes[index].State, compact[index])
		}
	}
	if _, present := compact[2]["continuation_eligible"]; present {
		t.Fatalf("done intent should not be continuation eligible: %+v", compact[2])
	}
}

func TestHintBatchUsesRichNotifierWithoutGenericDoubleNotify(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("hint notifier test", "hint notifier test", "hints", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	tools := NewToolSet(d.Exploration(task.ExplorationID), "human")
	genericCalls := 0
	tools.SetNotify(func() { genericCalls++ })
	var batches [][]string
	tools.SetHintNotifier(func(texts []string) { batches = append(batches, texts) })
	input := []byte(`{"hints":[{"text":"first"},{"text":"second"}]}`)
	if _, err := tools.addHint().Call(context.Background(), input, nil); err != nil {
		t.Fatal(err)
	}
	if genericCalls != 0 {
		t.Fatalf("rich hint path also called generic notifier %d times", genericCalls)
	}
	if len(batches) != 1 || len(batches[0]) != 2 {
		t.Fatalf("hint batch should produce one rich notification: %+v", batches)
	}
}

func TestRenderDoneTriggerIncludesStateOutputAndFacts(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("trigger test", "trigger test", "continue after exhaustion", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	exploration := d.Exploration(task.ExplorationID)
	intentID, err := exploration.AddIntent(map[string]any{"summary": "inspect authentication"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := exploration.AddNode(db.KindFact, map[string]any{"summary": "partial authentication result"}, 5, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := exploration.Link(intentID, db.RelYields, factID); err != nil {
		t.Fatal(err)
	}
	if _, err := exploration.AppendActivity(db.Activity{NodeID: &intentID, Kind: "result", Detail: "stopped after checking the login form"}); err != nil {
		t.Fatal(err)
	}
	if err := exploration.SetIntentState(intentID, "exhausted"); err != nil {
		t.Fatal(err)
	}
	rendered := renderTriggers(exploration, []TriggerEvent{{Kind: TriggerDone, IntentID: intentID}})
	for _, want := range []string{"inspect authentication", "exhausted", "stopped after checking the login form", "new fact ids"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("done trigger missing %q: %s", want, rendered)
		}
	}
}

func TestWorkerOutputTriggerReadsTailOfLongActivityLog(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("trigger tail test", "trigger tail test", "read latest output", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	exploration := d.Exploration(task.ExplorationID)
	withResult, _ := exploration.AddIntent(map[string]any{"summary": "has final result"}, 5, nil, "test")
	for i := 0; i < 1005; i++ {
		if _, err := exploration.AppendActivity(db.Activity{NodeID: &withResult, Kind: "text", Summary: fmt.Sprintf("old-%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := exploration.AppendActivity(db.Activity{NodeID: &withResult, Kind: "result", Summary: "final", Detail: "final-result"}); err != nil {
		t.Fatal(err)
	}
	if got := workerOutputForTrigger(exploration, withResult); got != "final-result" {
		t.Fatalf("latest result = %q, want final-result", got)
	}

	withoutResult, _ := exploration.AddIntent(map[string]any{"summary": "no result"}, 5, nil, "test")
	for i := 0; i < 1005; i++ {
		detail := fmt.Sprintf("text-%d", i)
		if i == 1004 {
			detail = "latest-text"
		}
		if _, err := exploration.AppendActivity(db.Activity{NodeID: &withoutResult, Kind: "text", Summary: fmt.Sprintf("old-%d", i), Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}
	if got := workerOutputForTrigger(exploration, withoutResult); got != "latest-text" {
		t.Fatalf("latest text = %q, want latest-text", got)
	}
}
