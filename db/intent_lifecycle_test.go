package db

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func lifecycleTestStore(t *testing.T) (*DB, *ExplorationStore) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	explorationID, err := d.CreateExploration("intent lifecycle", "verify lifecycle integrity")
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, explorationID)
		_ = d.Close()
	})
	return d, d.Exploration(explorationID)
}

func TestCompareAndSetIntentStateAllowsSingleWinner(t *testing.T) {
	_, store := lifecycleTestStore(t)
	intentID, err := store.AddIntent(map[string]any{"summary": "race pause"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := store.ClaimIntent(intentID, "work#1")
	if err != nil || !claimed {
		t.Fatalf("claim = %v, err=%v", claimed, err)
	}

	const contenders = 16
	start := make(chan struct{})
	var winners atomic.Int64
	var wg sync.WaitGroup
	wg.Add(contenders)
	for range contenders {
		go func() {
			defer wg.Done()
			<-start
			changed, transitionErr := store.CompareAndSetIntentState(intentID, "running", "paused")
			if transitionErr != nil {
				t.Errorf("CAS pause: %v", transitionErr)
				return
			}
			if changed {
				winners.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("CAS winners = %d, want exactly one", winners.Load())
	}
	changed, err := store.CompareAndSetIntentState(intentID, "running", "done")
	if err != nil || changed {
		t.Fatalf("stale worker completion overwrote pause: changed=%v err=%v", changed, err)
	}
	node, _ := store.GetNode(intentID)
	if node.State != "paused" {
		t.Fatalf("final state = %s, want paused", node.State)
	}
}

func TestSoftDeleteIntentRetainsOutputsAndReason(t *testing.T) {
	_, store := lifecycleTestStore(t)
	intentID, _ := store.AddIntent(map[string]any{"summary": "soft delete me"}, 5, nil, "test")
	factID, _ := store.AddNode(KindFact, map[string]any{"summary": "retained fact"}, 0, "confirmed", "test", nil)
	if err := store.Link(intentID, RelYields, factID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(Activity{NodeID: &intentID, Kind: "result", Summary: "retained trace"}); err != nil {
		t.Fatal(err)
	}
	summary, err := store.SoftDeleteIntent(intentID, "operator superseded this direction")
	if err != nil || summary != "soft delete me" {
		t.Fatalf("soft delete summary=%q err=%v", summary, err)
	}
	node, _ := store.GetNode(intentID)
	if node == nil || node.State != "deleted" || node.DeleteReason != "operator superseded this direction" {
		t.Fatalf("soft-deleted node = %+v", node)
	}
	if fact, _ := store.GetNode(factID); fact == nil {
		t.Fatal("soft delete removed a yielded fact")
	}
	activities, _, err := store.ActivityList(&intentID, 0, 10)
	if err != nil || len(activities) != 1 {
		t.Fatalf("soft delete activities = %+v, err=%v", activities, err)
	}
	frontier, _ := store.Frontier(10)
	if len(frontier) != 0 {
		t.Fatalf("deleted intent remained claimable: %+v", frontier)
	}
	if _, err := store.SoftDeleteIntent(intentID, "again"); err == nil {
		t.Fatal("deleting an already deleted intent should conflict")
	}
}

func TestCancelIntentRemovesOnlyExclusiveDescendants(t *testing.T) {
	_, store := lifecycleTestStore(t)
	first, _ := store.AddIntent(map[string]any{"summary": "first"}, 5, nil, "test")
	second, _ := store.AddIntent(map[string]any{"summary": "second"}, 5, nil, "test")
	exclusive, _ := store.AddNode(KindFact, map[string]any{"summary": "exclusive"}, 0, "confirmed", "test", nil)
	shared, _ := store.AddNode(KindFact, map[string]any{"summary": "shared"}, 0, "confirmed", "test", nil)
	for from, to := range map[int64]int64{first: exclusive, second: shared} {
		if err := store.Link(from, RelYields, to); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Link(first, RelYields, shared); err != nil {
		t.Fatal(err)
	}
	input, output, cacheRead, cacheWrite := 10, 4, 2, 1
	if _, err := store.AppendActivity(Activity{NodeID: &first, Kind: "result", InputTokens: &input, OutputTokens: &output, CacheReadTokens: &cacheRead, CacheWriteTokens: &cacheWrite}); err != nil {
		t.Fatal(err)
	}
	cleanup, err := store.CancelIntent(first)
	if err != nil {
		t.Fatal(err)
	}
	if cleanup.Intents != 1 || cleanup.Facts != 1 || cleanup.Activities != 1 {
		t.Fatalf("unexpected cleanup counts: %+v", cleanup)
	}
	if node, _ := store.GetNode(first); node != nil {
		t.Fatal("hard-deleted intent remains")
	}
	if node, _ := store.GetNode(exclusive); node != nil {
		t.Fatal("exclusive descendant remains")
	}
	if node, _ := store.GetNode(shared); node == nil {
		t.Fatal("shared descendant was deleted")
	}
	if node, _ := store.GetNode(second); node == nil {
		t.Fatal("surviving intent was deleted")
	}
	usage, err := store.TokenTotal()
	if err != nil || usage.InputTokens != 10 || usage.OutputTokens != 4 || usage.CacheReadTokens != 2 || usage.CacheWriteTokens != 1 {
		t.Fatalf("token rollup was not preserved exactly once: %+v err=%v", usage, err)
	}
}

func TestCancelIntentRejectsHardDeleteWithImmutableEvidence(t *testing.T) {
	d := scratchDB(t)
	task, err := d.CreateTask("evidence hard delete", "evidence hard delete", "preserve evidence", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "evidence-producing intent"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	findingNode, err := store.AddNode(KindFinding, map[string]any{"summary": "evidence-backed finding"}, 5, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(intentID, RelYields, findingNode); err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, findingNode, "exposure", "low", "evidence-backed finding", "proof", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := d.BindFindingEvidence(findingNode, "immutable-exchange", EvidenceRoleProof, "retain", 1,
		[]byte("GET /proof HTTP/1.1\nHost: target.example\n\n"), []byte("HTTP/1.1 200 OK\n\nproof"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := store.CancelIntent(intentID); !errors.Is(err, ErrEvidenceImmutable) {
		t.Fatalf("hard delete error = %v, want ErrEvidenceImmutable", err)
	}
	if node, _ := store.GetNode(intentID); node == nil {
		t.Fatal("rejected hard delete removed the intent")
	}
	if finding, _ := d.GetFindingByNodeID(findingNode); finding == nil || finding.ID != findingID {
		t.Fatal("rejected hard delete removed the standalone finding")
	}
	if _, err := d.GetEvidenceSnapshot(binding.SnapshotID); err != nil {
		t.Fatalf("rejected hard delete damaged evidence: %v", err)
	}
}

func TestReopenIntentOnlyAllowsUnfinishedStates(t *testing.T) {
	_, store := lifecycleTestStore(t)
	intentID, _ := store.AddIntent(map[string]any{"summary": "rerun"}, 5, nil, "test")
	if err := store.SetIntentState(intentID, "exhausted"); err != nil {
		t.Fatal(err)
	}
	changed, err := store.ReopenIntent(intentID)
	if err != nil || !changed {
		t.Fatalf("reopen exhausted = %v, err=%v", changed, err)
	}
	changed, err = store.ReopenIntent(intentID)
	if err != nil || changed {
		t.Fatalf("reopen open intent = %v, err=%v", changed, err)
	}
}

func TestDeletingFenceStateIsPersisted(t *testing.T) {
	_, store := lifecycleTestStore(t)
	intentID, _ := store.AddIntent(map[string]any{"summary": "delete fence"}, 5, nil, "test")
	changed, err := store.CompareAndSetIntentState(intentID, "open", "deleting")
	if err != nil || !changed {
		t.Fatalf("persist deleting fence: changed=%v err=%v", changed, err)
	}
	if _, err := store.SoftDeleteIntent(intentID, "operator cancelled"); err != nil {
		t.Fatalf("soft delete from deleting fence: %v", err)
	}
	node, _ := store.GetNode(intentID)
	if node == nil || node.State != "deleted" {
		t.Fatalf("node after fenced delete = %+v", node)
	}
}
