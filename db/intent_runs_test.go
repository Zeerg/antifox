package db

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestIntentRunValidationWithoutDB(t *testing.T) {
	for _, state := range []string{IntentRunFinished, IntentRunInterrupted, IntentRunAbandoned} {
		if !validIntentRunSettlementState(state) {
			t.Fatalf("state %q should be valid for settlement", state)
		}
	}
	for _, state := range []string{IntentRunRunning, "", "done", "cancelled"} {
		if validIntentRunSettlementState(state) {
			t.Fatalf("state %q should not be valid for settlement", state)
		}
	}
	// Invalid state is rejected before touching the DB handle.
	var d *DB
	if ok, err := d.FinishIntentRun(1, IntentRunRunning, ""); err == nil || ok {
		t.Fatalf("FinishIntentRun invalid state = %v, %v; want error", ok, err)
	}
}

func TestClaimIntentRunConcurrentClaimsHaveSingleWinner(t *testing.T) {
	d, store := lifecycleTestStore(t)
	intentID, err := store.AddIntent(map[string]any{"summary": "concurrent claim"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}

	const contenders = 16
	start := make(chan struct{})
	var (
		winners atomic.Int64
		wg      sync.WaitGroup
		mu      sync.Mutex
		run     *IntentRun
	)
	wg.Add(contenders)
	for i := 0; i < contenders; i++ {
		i := i
		go func() {
			defer wg.Done()
			<-start
			claimedRun, ok, claimErr := store.ClaimIntentRun(intentID,
				fmt.Sprintf("worker-%d", i), "instance-1", time.Minute)
			if claimErr != nil {
				t.Errorf("claim %d: %v", i, claimErr)
				return
			}
			if !ok {
				return
			}
			if claimedRun == nil {
				t.Errorf("winner %d returned nil run", i)
				return
			}
			winners.Add(1)
			mu.Lock()
			run = claimedRun
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()

	if winners.Load() != 1 {
		t.Fatalf("claim winners = %d, want 1", winners.Load())
	}
	if run == nil || run.Attempt != 1 || run.Generation != 1 || run.State != IntentRunRunning {
		t.Fatalf("winning run = %+v", run)
	}
	var active int
	if err := d.QueryRow(`SELECT count(*) FROM intent_runs
WHERE intent_id=$1 AND state=$2`, intentID, IntentRunRunning).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 1 {
		t.Fatalf("active runs = %d, want 1", active)
	}
	node, err := store.GetNode(intentID)
	if err != nil || node == nil || node.State != "running" {
		t.Fatalf("claimed intent node = %+v, err=%v", node, err)
	}
	var attemptCount int
	if err := d.QueryRow(`SELECT attempt_count FROM exploration_nodes WHERE id=$1`, intentID).Scan(&attemptCount); err != nil {
		t.Fatal(err)
	}
	if attemptCount != 1 {
		t.Fatalf("node attempt_count = %d, want 1", attemptCount)
	}
}

func TestIntentRunAttemptAndGenerationIncrement(t *testing.T) {
	d, store := lifecycleTestStore(t)
	intentID, err := store.AddIntent(map[string]any{"summary": "attempts"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}

	first, ok, err := store.ClaimIntentRun(intentID, "worker", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("first claim = %+v, %v, %v", first, ok, err)
	}
	if first.Attempt != 1 || first.Generation != 1 {
		t.Fatalf("first attempt/generation = %d/%d, want 1/1", first.Attempt, first.Generation)
	}
	if ok, err := d.FinishIntentRun(first.ID, IntentRunFinished, "done"); err != nil || !ok {
		t.Fatalf("finish first = %v, %v", ok, err)
	}
	if ok, err := store.CompareAndSetIntentState(intentID, "running", "open"); err != nil || !ok {
		t.Fatalf("reopen first = %v, %v", ok, err)
	}

	second, ok, err := store.ClaimIntentRun(intentID, "worker", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("second claim = %+v, %v, %v", second, ok, err)
	}
	if second.Attempt != first.Attempt+1 || second.Generation != first.Generation+1 {
		t.Fatalf("second attempt/generation = %d/%d, want %d/%d",
			second.Attempt, second.Generation, first.Attempt+1, first.Generation+1)
	}
	if ok, err := d.FinishIntentRun(second.ID, IntentRunFinished, "done"); err != nil || !ok {
		t.Fatalf("finish second = %v, %v", ok, err)
	}
	if ok, err := store.CompareAndSetIntentState(intentID, "running", "open"); err != nil || !ok {
		t.Fatalf("reopen second = %v, %v", ok, err)
	}

	third, ok, err := store.ClaimIntentRun(intentID, "worker", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("third claim = %+v, %v, %v", third, ok, err)
	}
	if third.Attempt != second.Attempt+1 || third.Generation != second.Generation+1 {
		t.Fatalf("third attempt/generation = %d/%d, want %d/%d",
			third.Attempt, third.Generation, second.Attempt+1, second.Generation+1)
	}
}

func TestStaleIntentRunCannotFinishNewerGeneration(t *testing.T) {
	d, store := lifecycleTestStore(t)
	intentID, err := store.AddIntent(map[string]any{"summary": "stale finish"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	stale, ok, err := store.ClaimIntentRun(intentID, "old-worker", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("stale claim = %+v, %v, %v", stale, ok, err)
	}
	if _, err := d.Exec(`UPDATE intent_runs SET lease_expires_at=now()-interval '1 second' WHERE id=$1`, stale.ID); err != nil {
		t.Fatal(err)
	}
	recovered, err := d.RecoverExpiredRuns(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	foundStale := false
	for _, r := range recovered {
		if r.ID == stale.ID && r.State == IntentRunInterrupted {
			foundStale = true
		}
	}
	if !foundStale {
		t.Fatalf("expired stale run not recovered: %+v", recovered)
	}

	fresh, ok, err := store.ClaimIntentRun(intentID, "new-worker", "instance-2", time.Minute)
	if err != nil || !ok {
		t.Fatalf("fresh claim = %+v, %v, %v", fresh, ok, err)
	}
	if fresh.Attempt != stale.Attempt+1 || fresh.Generation != stale.Generation+1 {
		t.Fatalf("fresh attempt/generation = %d/%d, want %d/%d",
			fresh.Attempt, fresh.Generation, stale.Attempt+1, stale.Generation+1)
	}

	ok, err = d.FinishIntentRun(stale.ID, IntentRunFinished, "late")
	if err != nil || ok {
		t.Fatalf("stale finish = %v, %v; want false, nil", ok, err)
	}
	var staleState, freshState string
	if err := d.QueryRow(`SELECT state FROM intent_runs WHERE id=$1`, stale.ID).Scan(&staleState); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT state FROM intent_runs WHERE id=$1`, fresh.ID).Scan(&freshState); err != nil {
		t.Fatal(err)
	}
	if staleState != IntentRunInterrupted || freshState != IntentRunRunning {
		t.Fatalf("states after stale finish = stale %q, fresh %q", staleState, freshState)
	}
	if ok, err := d.FinishIntentRun(fresh.ID, IntentRunFinished, "ok"); err != nil || !ok {
		t.Fatalf("fresh finish = %v, %v", ok, err)
	}
	if ok, err := d.FinishIntentRun(fresh.ID, IntentRunFinished, "again"); err != nil || ok {
		t.Fatalf("duplicate settlement = %v, %v; want false, nil", ok, err)
	}
}

func TestRecoverExpiredRunsRequeuesOnlyMatchingRunningIntent(t *testing.T) {
	d, store := lifecycleTestStore(t)
	matchID, err := store.AddIntent(map[string]any{"summary": "expired matching"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	mismatchID, err := store.AddIntent(map[string]any{"summary": "expired mismatched"}, 4, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	liveID, err := store.AddIntent(map[string]any{"summary": "live lease"}, 3, nil, "test")
	if err != nil {
		t.Fatal(err)
	}

	matchRun, ok, err := store.ClaimIntentRun(matchID, "worker", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim match = %+v, %v, %v", matchRun, ok, err)
	}
	mismatchRun, ok, err := store.ClaimIntentRun(mismatchID, "worker", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim mismatch = %+v, %v, %v", mismatchRun, ok, err)
	}
	liveRun, ok, err := store.ClaimIntentRun(liveID, "worker", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim live = %+v, %v, %v", liveRun, ok, err)
	}
	if _, err := d.Exec(`UPDATE intent_runs SET lease_expires_at=now()-interval '1 second' WHERE id = ANY($1)`,
		[]int64{matchRun.ID, mismatchRun.ID}); err != nil {
		t.Fatal(err)
	}
	// Simulate the mismatched node already belonging to a newer attempt; the
	// expired older run must not reopen it.
	if _, err := d.Exec(`UPDATE exploration_nodes
SET owner='new-worker', attempt_count=attempt_count+1 WHERE id=$1`, mismatchID); err != nil {
		t.Fatal(err)
	}

	recovered, err := d.RecoverExpiredRuns(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int64]string{}
	for _, r := range recovered {
		seen[r.ID] = r.State
		if r.EndedAt == nil {
			t.Fatalf("recovered run %d missing ended_at", r.ID)
		}
	}
	if seen[matchRun.ID] != IntentRunInterrupted || seen[mismatchRun.ID] != IntentRunInterrupted {
		t.Fatalf("recovered = %+v", recovered)
	}
	if _, ok := seen[liveRun.ID]; ok {
		t.Fatalf("unexpired run was recovered: %+v", recovered)
	}

	matchNode, _ := store.GetNode(matchID)
	mismatchNode, _ := store.GetNode(mismatchID)
	liveNode, _ := store.GetNode(liveID)
	if matchNode == nil || matchNode.State != "open" {
		t.Fatalf("matching intent not requeued: %+v", matchNode)
	}
	if mismatchNode == nil || mismatchNode.State != "running" {
		t.Fatalf("mismatched newer intent was overwritten: %+v", mismatchNode)
	}
	if liveNode == nil || liveNode.State != "running" {
		t.Fatalf("live intent changed: %+v", liveNode)
	}

	again, err := d.RecoverExpiredRuns(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range again {
		if r.ID == matchRun.ID || r.ID == mismatchRun.ID {
			t.Fatalf("recovery was not idempotent: %+v", again)
		}
	}
}

func TestInterruptRunsForInstanceIsIdempotent(t *testing.T) {
	d, store := lifecycleTestStore(t)
	firstIntent, err := store.AddIntent(map[string]any{"summary": "instance A"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	secondIntent, err := store.AddIntent(map[string]any{"summary": "instance B"}, 4, nil, "test")
	if err != nil {
		t.Fatal(err)
	}

	firstRun, ok, err := store.ClaimIntentRun(firstIntent, "worker-a", "instance-A", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim first = %+v, %v, %v", firstRun, ok, err)
	}
	secondRun, ok, err := store.ClaimIntentRun(secondIntent, "worker-b", "instance-B", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim second = %+v, %v, %v", secondRun, ok, err)
	}

	interrupted, err := d.InterruptRunsForInstance("instance-A", "graceful_shutdown")
	if err != nil {
		t.Fatal(err)
	}
	if len(interrupted) != 1 || interrupted[0].ID != firstRun.ID ||
		interrupted[0].State != IntentRunInterrupted || interrupted[0].EndCode != "graceful_shutdown" {
		t.Fatalf("interrupted runs = %+v", interrupted)
	}
	firstNode, _ := store.GetNode(firstIntent)
	secondNode, _ := store.GetNode(secondIntent)
	if firstNode == nil || firstNode.State != "open" {
		t.Fatalf("interrupted intent not requeued: %+v", firstNode)
	}
	if secondNode == nil || secondNode.State != "running" {
		t.Fatalf("other instance intent changed: %+v", secondNode)
	}
	var secondState string
	if err := d.QueryRow(`SELECT state FROM intent_runs WHERE id=$1`, secondRun.ID).Scan(&secondState); err != nil {
		t.Fatal(err)
	}
	if secondState != IntentRunRunning {
		t.Fatalf("other instance run state = %q, want running", secondState)
	}

	// A new run on the interrupted intent must not be touched by a repeated
	// interruption of the old instance.
	newRun, ok, err := store.ClaimIntentRun(firstIntent, "worker-new", "instance-C", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim after interrupt = %+v, %v, %v", newRun, ok, err)
	}
	again, err := d.InterruptRunsForInstance("instance-A", "graceful_shutdown")
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("repeat interruption not idempotent: %+v", again)
	}
	newNode, _ := store.GetNode(firstIntent)
	if newNode == nil || newNode.State != "running" {
		t.Fatalf("newer run node overwritten: %+v", newNode)
	}
	var newState string
	if err := d.QueryRow(`SELECT state FROM intent_runs WHERE id=$1`, newRun.ID).Scan(&newState); err != nil {
		t.Fatal(err)
	}
	if newState != IntentRunRunning {
		t.Fatalf("newer run state = %q, want running", newState)
	}
}

func TestTouchIntentRunAndSettlementFence(t *testing.T) {
	d, store := lifecycleTestStore(t)
	intentID, err := store.AddIntent(map[string]any{"summary": "heartbeat"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	run, ok, err := store.ClaimIntentRun(intentID, "worker", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim = %+v, %v, %v", run, ok, err)
	}
	var before time.Time
	if err := d.QueryRow(`SELECT lease_expires_at FROM intent_runs WHERE id=$1`, run.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.TouchIntentRun(run.ID, 5*time.Minute); err != nil || !ok {
		t.Fatalf("touch = %v, %v", ok, err)
	}
	var after time.Time
	if err := d.QueryRow(`SELECT lease_expires_at FROM intent_runs WHERE id=$1`, run.ID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if !after.After(before) {
		t.Fatalf("lease not extended: before=%v after=%v", before, after)
	}
	if ok, err := store.FinishIntentRun(run.ID, IntentRunAbandoned, "operator"); err != nil || !ok {
		t.Fatalf("finish = %v, %v", ok, err)
	}
	if ok, err := store.TouchIntentRun(run.ID, 5*time.Minute); err != nil || ok {
		t.Fatalf("touch settled run = %v, %v; want false, nil", ok, err)
	}
}

func TestClaimIntentCompatibilityWrapperCreatesRun(t *testing.T) {
	d, store := lifecycleTestStore(t)
	intentID, err := store.AddIntent(map[string]any{"summary": "legacy claim"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := store.ClaimIntent(intentID, "legacy-worker")
	if err != nil || !ok {
		t.Fatalf("ClaimIntent = %v, %v", ok, err)
	}
	var runCount int
	if err := d.QueryRow(`SELECT count(*) FROM intent_runs WHERE intent_id=$1 AND state=$2`,
		intentID, IntentRunRunning).Scan(&runCount); err != nil {
		t.Fatal(err)
	}
	if runCount != 1 {
		t.Fatalf("legacy ClaimIntent run count = %d, want 1", runCount)
	}
	if ok, err := store.ClaimIntent(intentID, "other"); err != nil || ok {
		t.Fatalf("second ClaimIntent = %v, %v; want false, nil", ok, err)
	}
}
