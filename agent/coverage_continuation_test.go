package agent

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"antifox/db"
)

func setupCoverageContinuationTest(t *testing.T, name string) (*db.DB, *db.Task, *db.ExplorationStore) {
	t.Helper()
	d := testDB(t)
	task, err := d.CreateTask(name, name, "exercise coverage continuation", "", nil, 0)
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	if err := d.SetCoverageRequired(task.ID, true); err != nil {
		d.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.DeleteTask(task.ID)
		d.Exec(`DELETE FROM assets WHERE domain=$1`, name+".example.com")
		d.Close()
	})
	exploration := d.Exploration(task.ExplorationID)
	if _, err := exploration.AddGoal(map[string]any{"text": "exercise coverage continuation"}, "test"); err != nil {
		t.Fatal(err)
	}
	_, err = d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://" + name + ".example.com", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Assets().AddAutoScope(task.ID, "service", name+".example.com", "https://"+name+".example.com", ""); err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(exploration, "test")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Companies())
	intentID, err := EnsureCoverageIntent(d.Assets(), exploration, task.ID)
	if err != nil || intentID == 0 {
		t.Fatalf("initial gap dispatch failed: id=%d err=%v", intentID, err)
	}
	return d, task, exploration
}

func setCoverageIntentState(t *testing.T, exploration *db.ExplorationStore, intentID int64, state string) {
	t.Helper()
	if err := exploration.SetIntentState(intentID, state); err != nil {
		t.Fatal(err)
	}
}

func TestTerminalCoverageDoneAdvancesWithoutReplay(t *testing.T) {
	d, task, exploration := setupCoverageContinuationTest(t, "coverage-done")
	first, err := exploration.Frontier(1)
	if err != nil || len(first) != 1 {
		t.Fatalf("initial intent missing: %+v err=%v", first, err)
	}
	setCoverageIntentState(t, exploration, first[0].ID, "done")

	wantPairs := [][]string{{"injection", "xss"}, {"ssrf", "file"}, {"logic", "exposure"}}
	for _, wantDomains := range wantPairs {
		intentID, err := EnsureCoverageIntent(d.Assets(), exploration, task.ID)
		if err != nil || intentID == 0 {
			t.Fatalf("next untried gap pair %v was not dispatched: id=%d err=%v", wantDomains, intentID, err)
		}
		node, _ := exploration.GetNode(intentID)
		meta, ok := readCoverageIntentMeta(node)
		if !ok || !reflect.DeepEqual(meta.Domains, wantDomains) {
			t.Fatalf("gap pair: got %+v want %v", meta.Domains, wantDomains)
		}
		if meta.ContinuationOf != 0 || strings.Contains(string(node.Payload), "Continuation of coverage intent") {
			t.Fatalf("done work must not be replayed as continuation: %s", node.Payload)
		}
		setCoverageIntentState(t, exploration, intentID, "done")
	}
	intentID, err := EnsureCoverageIntent(d.Assets(), exploration, task.ID)
	if err != nil || intentID != 0 {
		t.Fatalf("unchanged terminal done gaps must not loop: id=%d err=%v", intentID, err)
	}
}

func TestTerminalCoverageInterruptedGetsOneLinkedContinuation(t *testing.T) {
	for _, state := range []string{"exhausted", "blocked"} {
		t.Run(state, func(t *testing.T) {
			d, task, exploration := setupCoverageContinuationTest(t, "coverage-"+state)
			frontier, _ := exploration.Frontier(1)
			originalID := frontier[0].ID
			setCoverageIntentState(t, exploration, originalID, state)

			continuationID, err := EnsureCoverageIntent(d.Assets(), exploration, task.ID)
			if err != nil || continuationID == 0 || continuationID == originalID {
				t.Fatalf("interrupted intent should get a new continuation: id=%d err=%v", continuationID, err)
			}
			node, _ := exploration.GetNode(continuationID)
			meta, ok := readCoverageIntentMeta(node)
			if !ok || meta.ContinuationOf != originalID {
				t.Fatalf("continuation is not materially linked to prior intent: %s", node.Payload)
			}
			if !strings.Contains(string(node.Payload), state) || !strings.Contains(string(node.Payload), "resume from its recorded progress") {
				t.Fatalf("continuation lacks state-aware instructions: %s", node.Payload)
			}
			edges, _ := exploration.Edges(100)
			linked := false
			for _, edge := range edges {
				if edge.From == originalID && edge.To == continuationID && edge.Rel == db.RelDerivedFrom {
					linked = true
				}
			}
			if !linked {
				t.Fatalf("continuation edge missing: %+v", edges)
			}

			setCoverageIntentState(t, exploration, continuationID, state)
			nextID, err := EnsureCoverageIntent(d.Assets(), exploration, task.ID)
			if err != nil || nextID == 0 {
				t.Fatalf("next untried pair should follow completed continuation: id=%d err=%v", nextID, err)
			}
			next, _ := exploration.GetNode(nextID)
			nextMeta, _ := readCoverageIntentMeta(next)
			if nextMeta.ContinuationOf != 0 || !reflect.DeepEqual(nextMeta.Domains, []string{"injection", "xss"}) {
				t.Fatalf("interrupted lineage must not repeat blindly: %s", next.Payload)
			}
		})
	}
}

func TestCoverageContinuationNamesPriorIntent(t *testing.T) {
	// Keep a small direct check of the user-visible relationship in addition to
	// the structural continuation_of and graph-edge assertions above.
	d, task, exploration := setupCoverageContinuationTest(t, "coverage-summary")
	frontier, _ := exploration.Frontier(1)
	originalID := frontier[0].ID
	setCoverageIntentState(t, exploration, originalID, "exhausted")
	continuationID, err := EnsureCoverageIntent(d.Assets(), exploration, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	node, _ := exploration.GetNode(continuationID)
	if !strings.Contains(string(node.Payload), fmt.Sprintf("#%d", originalID)) {
		t.Fatalf("continuation summary does not identify prior intent: %s", node.Payload)
	}
}
