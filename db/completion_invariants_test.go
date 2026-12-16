package db

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRecoverOrphanedRunningIntentsRecoversLegacyAndSettled(t *testing.T) {
	d, store := lifecycleTestStore(t)

	legacyID, err := store.AddIntent(map[string]any{"summary": "legacy running"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE exploration_nodes
SET state='running', owner='legacy-worker', attempt_count=1,
    started_at=now()-interval '1 hour', last_activity_at=now()-interval '1 hour'
WHERE id=$1`, legacyID); err != nil {
		t.Fatal(err)
	}

	liveID, err := store.AddIntent(map[string]any{"summary": "live lease"}, 4, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	liveRun, ok, err := store.ClaimIntentRun(liveID, "worker-live", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim live = %+v, %v, %v", liveRun, ok, err)
	}

	settledID, err := store.AddIntent(map[string]any{"summary": "settled run orphan"}, 3, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	settledRun, ok, err := store.ClaimIntentRun(settledID, "worker-old", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim settled = %+v, %v, %v", settledRun, ok, err)
	}
	if ok, err := d.FinishIntentRun(settledRun.ID, IntentRunFinished, "done"); err != nil || !ok {
		t.Fatalf("finish settled journal = %v, %v", ok, err)
	}
	if node, _ := store.GetNode(settledID); node == nil || node.State != "running" {
		t.Fatalf("settled-run node should still be running before recovery: %+v", node)
	}

	recovered, err := d.RecoverOrphanedRunningIntents(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 2 {
		t.Fatalf("recovered = %v, want legacy %d and settled %d", recovered, legacyID, settledID)
	}
	seen := map[int64]bool{}
	for _, id := range recovered {
		seen[id] = true
	}
	if !seen[legacyID] || !seen[settledID] || seen[liveID] {
		t.Fatalf("recovered ids = %v, want {%d,%d} not %d", recovered, legacyID, settledID, liveID)
	}

	for _, id := range []int64{legacyID, settledID} {
		var state, deleteReason string
		var completedAt, startedAt, lastActivityAt *time.Time
		if err := d.QueryRow(`SELECT state, COALESCE(delete_reason,''), completed_at, started_at, last_activity_at
FROM exploration_nodes WHERE id=$1`, id).Scan(&state, &deleteReason, &completedAt, &startedAt, &lastActivityAt); err != nil {
			t.Fatal(err)
		}
		if state != "open" || deleteReason != "" || completedAt != nil || startedAt != nil || lastActivityAt != nil {
			t.Fatalf("recovered node %d = state:%q reason:%q completed:%v started:%v activity:%v",
				id, state, deleteReason, completedAt, startedAt, lastActivityAt)
		}
	}

	liveNode, _ := store.GetNode(liveID)
	if liveNode == nil || liveNode.State != "running" {
		t.Fatalf("live leased intent changed: %+v", liveNode)
	}
	var liveState string
	if err := d.QueryRow(`SELECT state FROM intent_runs WHERE id=$1`, liveRun.ID).Scan(&liveState); err != nil {
		t.Fatal(err)
	}
	if liveState != IntentRunRunning {
		t.Fatalf("live run state = %q, want running", liveState)
	}

	again, err := d.RecoverOrphanedRunningIntents(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("second recovery not idempotent: %v", again)
	}
}

func TestSettleIntentRunAtomicAndFenced(t *testing.T) {
	var nilDB *DB
	if _, err := nilDB.SettleIntentRun(1, IntentRunRunning, "", 2, "done"); err == nil {
		t.Fatal("invalid journal state must be rejected before DB access")
	}
	if _, err := nilDB.SettleIntentRun(1, IntentRunFinished, "", 2, "bogus"); err == nil {
		t.Fatal("invalid intent state must be rejected before DB access")
	}

	d, store := lifecycleTestStore(t)

	intentID, err := store.AddIntent(map[string]any{"summary": "atomic settle"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	run, ok, err := store.ClaimIntentRun(intentID, "worker", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim = %+v, %v, %v", run, ok, err)
	}
	ok, err = store.SettleIntentRun(run.ID, IntentRunFinished, "done", intentID, "done")
	if err != nil || !ok {
		t.Fatalf("settle = %v, %v", ok, err)
	}
	var (
		runState   string
		endCode    string
		endedAt    *time.Time
		nodeState  string
		completed  *time.Time
		lastActive *time.Time
	)
	if err := d.QueryRow(`SELECT state, end_code, ended_at FROM intent_runs WHERE id=$1`, run.ID).
		Scan(&runState, &endCode, &endedAt); err != nil {
		t.Fatal(err)
	}
	if runState != IntentRunFinished || endCode != "done" || endedAt == nil {
		t.Fatalf("settled run = state:%q code:%q ended:%v", runState, endCode, endedAt)
	}
	if err := d.QueryRow(`SELECT state, completed_at, last_activity_at FROM exploration_nodes WHERE id=$1`, intentID).
		Scan(&nodeState, &completed, &lastActive); err != nil {
		t.Fatal(err)
	}
	if nodeState != "done" || completed == nil || lastActive == nil {
		t.Fatalf("settled node = state:%q completed:%v activity:%v", nodeState, completed, lastActive)
	}
	originalEndedAt := *endedAt
	originalCompletedAt := *completed

	// Stale/already-settled run returns false and leaves both rows unchanged.
	if ok, err := store.SettleIntentRun(run.ID, IntentRunInterrupted, "again", intentID, "open"); err != nil || ok {
		t.Fatalf("stale settle = %v, %v; want false, nil", ok, err)
	}
	var staleEndedAt *time.Time
	var staleCompletedAt *time.Time
	if err := d.QueryRow(`SELECT state, end_code, ended_at FROM intent_runs WHERE id=$1`, run.ID).
		Scan(&runState, &endCode, &staleEndedAt); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT state, completed_at FROM exploration_nodes WHERE id=$1`, intentID).
		Scan(&nodeState, &staleCompletedAt); err != nil {
		t.Fatal(err)
	}
	if runState != IntentRunFinished || endCode != "done" || staleEndedAt == nil || !staleEndedAt.Equal(originalEndedAt) {
		t.Fatalf("stale settle mutated run: state=%q code=%q ended=%v", runState, endCode, staleEndedAt)
	}
	if nodeState != "done" || staleCompletedAt == nil || !staleCompletedAt.Equal(originalCompletedAt) {
		t.Fatalf("stale settle mutated node: state=%q completed=%v", nodeState, staleCompletedAt)
	}

	// Mismatched intent returns false and changes neither intent nor journal.
	intent2, _ := store.AddIntent(map[string]any{"summary": "settle target 2"}, 4, nil, "test")
	intent3, _ := store.AddIntent(map[string]any{"summary": "mismatched intent"}, 3, nil, "test")
	run2, ok, err := store.ClaimIntentRun(intent2, "worker", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim 2 = %+v, %v, %v", run2, ok, err)
	}
	if ok, err := store.SettleIntentRun(run2.ID, IntentRunFinished, "done", intent3, "done"); err != nil || ok {
		t.Fatalf("mismatched settle = %v, %v; want false, nil", ok, err)
	}
	if err := d.QueryRow(`SELECT state, COALESCE(end_code,''), ended_at FROM intent_runs WHERE id=$1`, run2.ID).
		Scan(&runState, &endCode, &endedAt); err != nil {
		t.Fatal(err)
	}
	if runState != IntentRunRunning || endCode != "" || endedAt != nil {
		t.Fatalf("mismatched settle mutated run: state=%q code=%q ended=%v", runState, endCode, endedAt)
	}
	node2, _ := store.GetNode(intent2)
	node3, _ := store.GetNode(intent3)
	if node2 == nil || node2.State != "running" || node3 == nil || node3.State != "open" {
		t.Fatalf("mismatched settle mutated nodes: intent2=%+v intent3=%+v", node2, node3)
	}

	// If the node is no longer running, the journal update rolls back too.
	if ok, err := store.CompareAndSetIntentState(intent2, "running", "paused"); err != nil || !ok {
		t.Fatalf("pause node2 = %v, %v", ok, err)
	}
	if ok, err := store.SettleIntentRun(run2.ID, IntentRunFinished, "done", intent2, "done"); err != nil || ok {
		t.Fatalf("settle non-running node = %v, %v; want false, nil", ok, err)
	}
	if err := d.QueryRow(`SELECT state, COALESCE(end_code,''), ended_at FROM intent_runs WHERE id=$1`, run2.ID).
		Scan(&runState, &endCode, &endedAt); err != nil {
		t.Fatal(err)
	}
	if runState != IntentRunRunning || endCode != "" || endedAt != nil {
		t.Fatalf("failed node precondition did not roll back run: state=%q code=%q ended=%v", runState, endCode, endedAt)
	}
	node2, _ = store.GetNode(intent2)
	if node2 == nil || node2.State != "paused" {
		t.Fatalf("failed node precondition changed node: %+v", node2)
	}

	// Open settlement clears completed_at and uses the DB-level method.
	intent4, _ := store.AddIntent(map[string]any{"summary": "open settle"}, 2, nil, "test")
	run4, ok, err := store.ClaimIntentRun(intent4, "worker", "instance-1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim 4 = %+v, %v, %v", run4, ok, err)
	}
	if _, err := d.Exec(`UPDATE exploration_nodes SET completed_at=now() WHERE id=$1`, intent4); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.SettleIntentRun(run4.ID, IntentRunInterrupted, "paused", intent4, "open"); err != nil || !ok {
		t.Fatalf("db settle open = %v, %v", ok, err)
	}
	node4, _ := store.GetNode(intent4)
	if node4 == nil || node4.State != "open" {
		t.Fatalf("open-settled node = %+v", node4)
	}
	var completed4 *time.Time
	if err := d.QueryRow(`SELECT completed_at FROM exploration_nodes WHERE id=$1`, intent4).Scan(&completed4); err != nil {
		t.Fatal(err)
	}
	if completed4 != nil {
		t.Fatalf("open settlement did not clear completed_at: %v", completed4)
	}
}

func TestProofContractFrozenAfterExecutionStarts(t *testing.T) {
	d := scratchDB(t)
	task, _ := createConclusionTestTask(t, d, "proof contract freeze")
	if ok, err := d.SetTaskProofContract(task.ID, TaskModeProof, 3); err != nil || !ok {
		t.Fatalf("set proof contract = %v, %v", ok, err)
	}
	if _, err := d.Exec(`UPDATE tasks SET started_at=now() WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		allowed, used, limit, err := d.ReservePlannerRound(task.ID)
		if err != nil || !allowed || used != i+1 || limit != 3 {
			t.Fatalf("reserve round %d = %v/%d/%d, %v", i+1, allowed, used, limit, err)
		}
	}
	if ok, err := d.SetTaskProofContract(task.ID, TaskModePentest, 0); !errors.Is(err, ErrProofContractFrozen) || ok {
		t.Fatalf("leaving started proof mode = %v, %v; want frozen error", ok, err)
	}
	if ok, err := d.SetTaskProofContract(task.ID, TaskModeLegacy, 0); !errors.Is(err, ErrProofContractFrozen) || ok {
		t.Fatalf("legacy downgrade after start = %v, %v; want frozen error", ok, err)
	}
	if ok, err := d.SetTaskProofContract(task.ID, TaskModeProof, 1); !errors.Is(err, ErrProofContractFrozen) || ok {
		t.Fatalf("budget below used rounds = %v, %v; want frozen error", ok, err)
	}
	got, err := d.GetTask(task.ID)
	if err != nil || got == nil {
		t.Fatalf("get task: %+v, %v", got, err)
	}
	if got.TaskMode != TaskModeProof || got.MaxPlannerRounds != 3 || got.PlannerRoundsUsed != 2 {
		t.Fatalf("rejected contract updates mutated task: %+v", got)
	}
	if ok, err := d.SetTaskProofContract(task.ID, TaskModeProof, 5); err != nil || !ok {
		t.Fatalf("increase budget after start = %v, %v; want allowed", ok, err)
	}
	got, _ = d.GetTask(task.ID)
	if got.TaskMode != TaskModeProof || got.MaxPlannerRounds != 5 {
		t.Fatalf("increased proof contract = %+v", got)
	}

	// The freeze applies only once execution has actually started.
	pending, _ := createConclusionTestTask(t, d, "proof contract not started")
	if ok, err := d.SetTaskProofContract(pending.ID, TaskModeProof, 3); err != nil || !ok {
		t.Fatalf("set pending proof contract = %v, %v", ok, err)
	}
	if ok, err := d.SetTaskProofContract(pending.ID, TaskModePentest, 0); err != nil || !ok {
		t.Fatalf("change mode before start = %v, %v; want allowed", ok, err)
	}
}

func TestDeliverableIdentityMigrationDeduplicatesAndDropsLegacyUniqueness(t *testing.T) {
	d := scratchDB(t)
	task, err := d.CreateTask("deliverable migration", "deliverable migration", "test goal", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	sha := strings.Repeat("a", 64)

	// Simulate a pre-upgrade schema: no composite unique identity yet, and an old
	// incompatible unique constraint + unique index that must be replaced.
	if _, err := d.Exec(`DROP INDEX IF EXISTS uq_task_deliverables_identity`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`CREATE UNIQUE INDEX legacy_task_deliverables_uniq ON task_deliverables(task_id, source_path, id)`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`ALTER TABLE task_deliverables ADD CONSTRAINT legacy_task_deliverables_key UNIQUE (task_id, source_path, id)`); err != nil {
		t.Fatal(err)
	}
	insert := func(intentID int64, sourcePath, status string) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`
INSERT INTO task_deliverables(task_id, producing_intent_id, source_path, size, sha256, declared_by, verification_status)
VALUES ($1,$2,$3,1,$4,'test',$5) RETURNING id`,
			task.ID, intentID, sourcePath, sha, status).Scan(&id); err != nil {
			t.Fatalf("insert deliverable %s/%s: %v", sourcePath, status, err)
		}
		return id
	}

	verifiedLower := insert(11, "dup.txt", DeliverableVerified)
	_ = insert(11, "dup.txt", DeliverableRejected)
	_ = insert(11, "dup.txt", DeliverableUnverified)
	otherIntent := insert(12, "dup.txt", DeliverableUnverified) // different intent: must remain
	_ = insert(11, "unverified.txt", DeliverableUnverified)
	unverifiedHigher := insert(11, "unverified.txt", DeliverableUnverified)
	_ = insert(11, "verified.txt", DeliverableVerified)
	verifiedHigher := insert(11, "verified.txt", DeliverableVerified)

	// Re-applying the schema performs the dedupe and installs the composite
	// unique index, dropping the incompatible legacy uniqueness.
	if _, err := d.Exec(schemaSQL); err != nil {
		t.Fatalf("apply schema migration: %v", err)
	}
	// Idempotent second application.
	if _, err := d.Exec(schemaSQL); err != nil {
		t.Fatalf("re-apply schema migration: %v", err)
	}

	var legacyCount int
	if err := d.QueryRow(`
SELECT count(*) FROM pg_constraint
WHERE conrelid='task_deliverables'::regclass AND conname='legacy_task_deliverables_key'`).Scan(&legacyCount); err != nil {
		t.Fatal(err)
	}
	if legacyCount != 0 {
		t.Fatal("legacy unique constraint was not dropped")
	}
	if err := d.QueryRow(`
SELECT count(*) FROM pg_class WHERE relname='legacy_task_deliverables_uniq'`).Scan(&legacyCount); err != nil {
		t.Fatal(err)
	}
	if legacyCount != 0 {
		t.Fatal("legacy unique index was not dropped")
	}

	type deliverableKey struct {
		path     string
		intentID int64
	}
	remaining := map[deliverableKey][]int64{}
	rows, err := d.Query(`SELECT id, producing_intent_id, source_path, verification_status FROM task_deliverables WHERE task_id=$1 ORDER BY id`, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id, intentID int64
		var path, status string
		if err := rows.Scan(&id, &intentID, &path, &status); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		key := deliverableKey{path: path, intentID: intentID}
		remaining[key] = append(remaining[key], id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	wantWinners := map[deliverableKey]int64{
		{path: "dup.txt", intentID: 11}:        verifiedLower,
		{path: "dup.txt", intentID: 12}:        otherIntent,
		{path: "unverified.txt", intentID: 11}: unverifiedHigher,
		{path: "verified.txt", intentID: 11}:   verifiedHigher,
	}
	for key, wantID := range wantWinners {
		ids := remaining[key]
		if len(ids) != 1 || ids[0] != wantID {
			t.Fatalf("remaining rows for %+v = %v, want only id %d", key, ids, wantID)
		}
	}
	if len(remaining) != len(wantWinners) {
		t.Fatalf("remaining keys = %v, want %d keys", remaining, len(wantWinners))
	}
	if _, err := d.Exec(`
INSERT INTO task_deliverables(task_id, producing_intent_id, source_path, size, sha256, declared_by, verification_status)
VALUES ($1, 11, 'dup.txt', 1, $2, 'test', 'unverified')`, task.ID, sha); err == nil {
		t.Fatal("composite unique index did not reject duplicate identity")
	}
}

func TestLegacyMetGoalCompatibilityAndProofRequirement(t *testing.T) {
	d := scratchDB(t)

	legacyTask, legacyES := createConclusionTestTask(t, d, "legacy met goal")
	if ok, err := d.SetTaskProofContract(legacyTask.ID, TaskModeLegacy, 0); err != nil || !ok {
		t.Fatalf("set legacy contract = %v, %v", ok, err)
	}
	legacyGoal, _ := legacyES.AddGoal(map[string]any{"text": "legacy goal"}, "test")
	if err := legacyES.SetNodeState(legacyGoal, "met"); err != nil {
		t.Fatal(err)
	}
	complete, result, pending, err := d.GoalCompletionStatus(legacyTask.ID)
	if err != nil || !complete || result != GoalOutcomeAchieved || len(pending) != 0 {
		t.Fatalf("legacy met status = complete:%v result:%q pending:%v err:%v", complete, result, pending, err)
	}
	if ok, why, err := d.CanFinalizeTask(legacyTask.ID); err != nil || !ok {
		t.Fatalf("legacy met finalize = %v %q %v", ok, why, err)
	}
	completionID, err := d.CreateCompletionManifest(legacyTask.ID, nil)
	if err != nil || completionID == "" {
		t.Fatalf("legacy zero-deliverable completion = %q, %v", completionID, err)
	}

	// Default pentest mode also retains met-goal read compatibility.
	pentestTask, pentestES := createConclusionTestTask(t, d, "pentest met goal")
	pentestGoal, _ := pentestES.AddGoal(map[string]any{"text": "pentest goal"}, "test")
	if err := pentestES.SetNodeState(pentestGoal, "met"); err != nil {
		t.Fatal(err)
	}
	complete, result, pending, err = d.GoalCompletionStatus(pentestTask.ID)
	if err != nil || !complete || result != GoalOutcomeAchieved || len(pending) != 0 {
		t.Fatalf("pentest met status = complete:%v result:%q pending:%v err:%v", complete, result, pending, err)
	}

	// Proof mode requires an explicit approved conclusion even when the goal
	// node itself is marked met.
	proofTask, proofES := createConclusionTestTask(t, d, "proof met without conclusion")
	if ok, err := d.SetTaskProofContract(proofTask.ID, TaskModeProof, 2); err != nil || !ok {
		t.Fatalf("set proof contract = %v, %v", ok, err)
	}
	proofGoal, _ := proofES.AddGoal(map[string]any{"text": "proof goal"}, "test")
	if err := proofES.SetNodeState(proofGoal, "met"); err != nil {
		t.Fatal(err)
	}
	complete, _, pending, err = d.GoalCompletionStatus(proofTask.ID)
	if err != nil || complete || len(pending) != 1 || pending[0] != proofGoal {
		t.Fatalf("proof met status = complete:%v pending:%v err:%v", complete, pending, err)
	}
	if ok, _, err := d.CanFinalizeTask(proofTask.ID); err != nil || ok {
		t.Fatalf("proof met without conclusion finalize = %v, %v; want false, nil", ok, err)
	}
}

func TestDeliverableCompositeIdentitySnapshotsAndDelete(t *testing.T) {
	d := scratchDB(t)
	task, es := createConclusionTestTask(t, d, "deliverable identity")
	intent1, _ := es.AddIntent(map[string]any{"summary": "intent 1"}, 5, nil, "planner")
	intent2, _ := es.AddIntent(map[string]any{"summary": "intent 2"}, 4, nil, "planner")
	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)

	// Same relative path from different intents is allowed.
	dl1, err := d.DeclareDeliverable(task.ID, intent1, "shared/report.md", "worker-1", 10, shaA)
	if err != nil {
		t.Fatalf("declare intent1 shared path: %v", err)
	}
	dl2, err := d.DeclareDeliverable(task.ID, intent2, "shared/report.md", "worker-2", 10, shaB)
	if err != nil {
		t.Fatalf("declare intent2 same path: %v", err)
	}
	if dl1.ID == dl2.ID {
		t.Fatal("same path from different intents returned same id")
	}
	// Same intent + same path conflicts.
	if _, err := d.DeclareDeliverable(task.ID, intent1, "shared/report.md", "worker-1", 10, shaA); err == nil {
		t.Fatal("duplicate same intent+path declaration succeeded")
	}
	if _, err := d.DeclareDeliverableWithSnapshot(task.ID, intent1, "shared/report.md", "worker-1", 10, shaA, "snap-dup.bin", 10, shaA); err == nil {
		t.Fatal("duplicate snapshot declaration for same intent+path succeeded")
	}

	// Snapshot metadata is stored and returned.
	dlSnap, err := d.DeclareDeliverableWithSnapshot(task.ID, intent1, "snap.txt", "worker-1", 12, shaA, "snap-abc.bin", 12, shaA)
	if err != nil {
		t.Fatalf("declare with snapshot: %v", err)
	}
	if dlSnap.SnapshotStoredPath != "snap-abc.bin" || dlSnap.SnapshotSize != 12 ||
		dlSnap.SnapshotSHA256 != shaA || dlSnap.SnapshotCreatedAt == nil {
		t.Fatalf("snapshot declaration = %+v", dlSnap)
	}
	// Snapshot fields must match declared size/hash and be valid.
	if _, err := d.DeclareDeliverableWithSnapshot(task.ID, intent1, "bad-size.txt", "worker-1", 12, shaA, "snap-bad.bin", 11, shaA); err == nil {
		t.Fatal("accepted snapshot size mismatch")
	}
	if _, err := d.DeclareDeliverableWithSnapshot(task.ID, intent1, "bad-hash.txt", "worker-1", 12, shaA, "snap-bad.bin", 12, shaB); err == nil {
		t.Fatal("accepted snapshot hash mismatch")
	}
	if _, err := d.DeclareDeliverableWithSnapshot(task.ID, intent1, "bad-path.txt", "worker-1", 12, shaA, "../snap-bad.bin", 12, shaA); err == nil {
		t.Fatal("accepted snapshot path traversal")
	}
	if _, err := d.DeclareDeliverableWithSnapshot(task.ID, intent1, "bad-missing.txt", "worker-1", 12, shaA, "", 12, shaA); err == nil {
		t.Fatal("accepted snapshot without stored path")
	}
	// Compatibility wrapper stores no snapshot metadata.
	dlNoSnap, err := d.DeclareDeliverable(task.ID, intent2, "nosnap.txt", "worker-2", 3, shaB)
	if err != nil {
		t.Fatalf("declare without snapshot: %v", err)
	}
	if dlNoSnap.SnapshotStoredPath != "" || dlNoSnap.SnapshotSize != 0 || dlNoSnap.SnapshotSHA256 != "" || dlNoSnap.SnapshotCreatedAt != nil {
		t.Fatalf("wrapper declaration has snapshot metadata: %+v", dlNoSnap)
	}
	list, err := d.ListDeliverables(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 4 {
		t.Fatalf("ListDeliverables len = %d, want 4", len(list))
	}
	foundSnap := false
	for _, dl := range list {
		if dl.ID == dlSnap.ID {
			foundSnap = true
			if dl.SnapshotStoredPath != "snap-abc.bin" || dl.SnapshotSize != 12 ||
				dl.SnapshotSHA256 != shaA || dl.SnapshotCreatedAt == nil {
				t.Fatalf("ListDeliverables snapshot fields = %+v", dl)
			}
		}
	}
	if !foundSnap {
		t.Fatal("ListDeliverables missing snapshot declaration")
	}

	// Delete works pre-completion and is idempotent.
	if ok, err := d.DeleteDeliverable(task.ID, dl2.ID); err != nil || !ok {
		t.Fatalf("delete deliverable = %v, %v", ok, err)
	}
	if ok, err := d.DeleteDeliverable(task.ID, dl2.ID); err != nil || ok {
		t.Fatalf("repeat delete = %v, %v; want false, nil", ok, err)
	}
	afterDelete, err := d.ListDeliverables(task.ID)
	if err != nil || len(afterDelete) != 3 {
		t.Fatalf("deliverables after delete = %d, err=%v", len(afterDelete), err)
	}

	// Non-proof tasks finalize with zero deliverables and unverified/rejected
	// declarations do not block completion.
	nonProof, nonProofES := createConclusionTestTask(t, d, "non-proof deliverables")
	nonProofGoal, _ := nonProofES.AddGoal(map[string]any{"text": "non-proof goal"}, "test")
	if err := nonProofES.SetNodeState(nonProofGoal, "met"); err != nil {
		t.Fatal(err)
	}
	nonProofIntent, _ := nonProofES.AddIntent(map[string]any{"summary": "non-proof intent"}, 5, nil, "planner")
	unverified, err := d.DeclareDeliverable(nonProof.ID, nonProofIntent, "unverified.txt", "worker", 1, shaA)
	if err != nil {
		t.Fatal(err)
	}
	rejected, err := d.DeclareDeliverable(nonProof.ID, nonProofIntent, "rejected.txt", "worker", 2, shaB)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := d.VerifyDeliverable(nonProof.ID, rejected.ID, "operator", shaA); err != nil || ok {
		t.Fatalf("mismatched verify = %v, %v; want false, nil", ok, err)
	}
	if ok, why, err := d.CanFinalizeTask(nonProof.ID); err != nil || !ok {
		t.Fatalf("non-proof finalize with unverified/rejected = %v %q %v", ok, why, err)
	}
	if _, err := d.CreateCompletionManifest(nonProof.ID, nil); err != nil {
		t.Fatalf("non-proof completion with zero manifest files: %v", err)
	}
	if ok, err := d.DeleteDeliverable(nonProof.ID, unverified.ID); err == nil || ok {
		t.Fatalf("delete after completion = %v, %v; want error", ok, err)
	}

	// Proof tasks require verified deliverables, allow the same source path from
	// different intents in one manifest, reject conflicting duplicate keys, and
	// fall back to declaration snapshot metadata when final snapshot fields are
	// omitted.
	proofTask, proofES := createConclusionTestTask(t, d, "proof composite manifest")
	if ok, err := d.SetTaskProofContract(proofTask.ID, TaskModeProof, 2); err != nil || !ok {
		t.Fatalf("set proof contract = %v, %v", ok, err)
	}
	pIntent1, _ := proofES.AddIntent(map[string]any{"summary": "proof intent 1"}, 5, nil, "planner")
	pIntent2, _ := proofES.AddIntent(map[string]any{"summary": "proof intent 2"}, 4, nil, "planner")
	pGoal, _ := proofES.AddGoal(map[string]any{"text": "proof goal"}, "test")
	pFact := addObservedFact(t, proofES, "proof evidence")
	if _, err := d.ProposeGoalConclusion(proofTask.ID, pGoal, GoalOutcomeAchieved, "done", "planner", []int64{pFact}); err != nil {
		t.Fatal(err)
	}
	pdl1, err := d.DeclareDeliverableWithSnapshot(proofTask.ID, pIntent1, "same.txt", "worker-1", 5, shaA, "snap-i1.bin", 5, shaA)
	if err != nil {
		t.Fatal(err)
	}
	pdl2, err := d.DeclareDeliverableWithSnapshot(proofTask.ID, pIntent2, "same.txt", "worker-2", 7, shaB, "snap-i2.bin", 7, shaB)
	if err != nil {
		t.Fatal(err)
	}
	if ok, why, err := d.CanFinalizeTask(proofTask.ID); err != nil || ok || !strings.Contains(why, "awaiting verification") {
		t.Fatalf("proof finalize before verification = %v %q %v", ok, why, err)
	}
	if ok, err := d.VerifyDeliverable(proofTask.ID, pdl1.ID, "operator", shaA); err != nil || !ok {
		t.Fatalf("verify pdl1 = %v, %v", ok, err)
	}
	if ok, err := d.VerifyDeliverable(proofTask.ID, pdl2.ID, "operator", shaB); err != nil || !ok {
		t.Fatalf("verify pdl2 = %v, %v", ok, err)
	}
	conflicting := []CompletionFile{
		{SourcePath: "same.txt", StoredPath: "snap-i1.bin", Size: 5, SHA256: shaA, ProducingIntentID: pIntent1, VerificationStatus: DeliverableVerified},
		{SourcePath: "same.txt", StoredPath: "snap-i2.bin", Size: 7, SHA256: shaB, ProducingIntentID: pIntent1, VerificationStatus: DeliverableVerified},
	}
	if _, err := d.CreateCompletionManifest(proofTask.ID, conflicting); err == nil || !strings.Contains(err.Error(), "conflicting duplicate") {
		t.Fatalf("conflicting duplicate manifest error = %v", err)
	}
	good := []CompletionFile{
		{SourcePath: "same.txt", ProducingIntentID: pIntent1, VerificationStatus: DeliverableVerified},
		{SourcePath: "same.txt", StoredPath: "snap-i2.bin", Size: 7, SHA256: shaB, ProducingIntentID: pIntent2, VerificationStatus: DeliverableVerified},
	}
	completionID, err := d.CreateCompletionManifest(proofTask.ID, good)
	if err != nil {
		t.Fatalf("create composite manifest: %v", err)
	}
	manifest, err := d.GetCompletionManifestByID(completionID)
	if err != nil || manifest == nil || len(manifest.Files) != 2 {
		t.Fatalf("composite manifest = %+v, err=%v", manifest, err)
	}
	for _, f := range manifest.Files {
		if f.SourcePath != "same.txt" {
			t.Fatalf("manifest file source = %q", f.SourcePath)
		}
		switch f.ProducingIntentID {
		case pIntent1:
			if f.StoredPath != "snap-i1.bin" || f.Size != 5 || f.SHA256 != shaA {
				t.Fatalf("snapshot fallback manifest file = %+v", f)
			}
		case pIntent2:
			if f.StoredPath != "snap-i2.bin" || f.Size != 7 || f.SHA256 != shaB {
				t.Fatalf("second manifest file = %+v", f)
			}
		default:
			t.Fatalf("unexpected manifest producing intent %d", f.ProducingIntentID)
		}
	}
}

func TestListGoalConclusionsOrderedWithEvidenceSnapshots(t *testing.T) {
	d := scratchDB(t)
	task, es := createConclusionTestTask(t, d, "list goal conclusions")
	otherTask, otherES := createConclusionTestTask(t, d, "other goal conclusions")

	if empty, err := d.ListGoalConclusions(task.ID); err != nil || len(empty) != 0 {
		t.Fatalf("empty ListGoalConclusions = %#v, err=%v", empty, err)
	}
	if _, err := d.ListGoalConclusions(0); err == nil {
		t.Fatal("ListGoalConclusions(0) should error")
	}

	goal1, _ := es.AddGoal(map[string]any{"text": "goal 1"}, "test")
	goal2, _ := es.AddGoal(map[string]any{"text": "goal 2"}, "test")
	fact1 := addObservedFact(t, es, "evidence one")
	fact2 := addObservedFact(t, es, "evidence two")
	otherGoal, _ := otherES.AddGoal(map[string]any{"text": "other goal"}, "test")
	otherFact := addObservedFact(t, otherES, "other evidence")

	first, err := d.ProposeGoalConclusion(task.ID, goal1, GoalOutcomeAchieved, "proved one", "planner", []int64{fact1})
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.ProposeGoalConclusion(task.ID, goal2, GoalOutcomeNotAchieved, "negative two", "planner", []int64{fact2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ProposeGoalConclusion(otherTask.ID, otherGoal, GoalOutcomeAchieved, "other", "planner", []int64{otherFact}); err != nil {
		t.Fatal(err)
	}

	got, err := d.ListGoalConclusions(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("ListGoalConclusions len = %d, want 2: %+v", len(got), got)
	}
	if got[0].ID != first.ID || got[1].ID != second.ID {
		t.Fatalf("ListGoalConclusions ids = [%d,%d], want [%d,%d]", got[0].ID, got[1].ID, first.ID, second.ID)
	}
	if got[0].Outcome != GoalOutcomeAchieved || got[0].State != GoalConclusionApproved {
		t.Fatalf("first conclusion = %+v", got[0])
	}
	if got[1].Outcome != GoalOutcomeNotAchieved || got[1].State != GoalConclusionProposed {
		t.Fatalf("second conclusion = %+v", got[1])
	}
	if len(got[0].Evidence) != 1 || got[0].Evidence[0].EvidenceNodeID != fact1 ||
		!strings.Contains(string(got[0].Evidence[0].PayloadSnapshot), "evidence one") {
		t.Fatalf("first conclusion evidence = %+v", got[0].Evidence)
	}
	if len(got[1].Evidence) != 1 || got[1].Evidence[0].EvidenceNodeID != fact2 ||
		!strings.Contains(string(got[1].Evidence[0].PayloadSnapshot), "evidence two") {
		t.Fatalf("second conclusion evidence = %+v", got[1].Evidence)
	}
}

func TestTokenTotalsIncludeRetryAttemptsButLatestResultStaysResultOnly(t *testing.T) {
	d := scratchDB(t)
	expID, err := d.CreateExploration("retry token accounting", "include attempt usage")
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(expID)
	intentID, err := store.AddIntent(map[string]any{"summary": "retry intent"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	in := func(v int) *int { return &v }

	// Live cumulative usage rows are not token totals.
	if _, err := store.AppendActivity(Activity{NodeID: &intentID, Worker: "worker-1", Kind: "usage",
		InputTokens: in(100), OutputTokens: in(100), CacheReadTokens: in(100), CacheWriteTokens: in(100)}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(Activity{NodeID: &intentID, Worker: "worker-1", Kind: "result",
		Summary: "final-result", InputTokens: in(10), OutputTokens: in(4), CacheReadTokens: in(2), CacheWriteTokens: in(1)}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(Activity{NodeID: &intentID, Worker: "worker-1", Kind: "attempt",
		IsError: true, Summary: "attempt 1/3", InputTokens: in(7), OutputTokens: in(3), CacheReadTokens: in(1), CacheWriteTokens: in(2)}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(Activity{NodeID: &intentID, Worker: "worker-2", Kind: "attempt",
		IsError: true, Summary: "attempt 1/3", InputTokens: in(1), OutputTokens: in(1)}); err != nil {
		t.Fatal(err)
	}

	wantTotal := TokenUsage{InputTokens: 18, OutputTokens: 8, CacheReadTokens: 3, CacheWriteTokens: 3}
	got, err := store.TokenTotal()
	if err != nil {
		t.Fatal(err)
	}
	if got.InputTokens != wantTotal.InputTokens || got.OutputTokens != wantTotal.OutputTokens ||
		got.CacheReadTokens != wantTotal.CacheReadTokens || got.CacheWriteTokens != wantTotal.CacheWriteTokens {
		t.Fatalf("TokenTotal = %+v, want %+v", got, wantTotal)
	}

	all, err := d.TokenTotalsAll()
	if err != nil {
		t.Fatal(err)
	}
	if u := all[expID]; u.InputTokens != wantTotal.InputTokens || u.OutputTokens != wantTotal.OutputTokens ||
		u.CacheReadTokens != wantTotal.CacheReadTokens || u.CacheWriteTokens != wantTotal.CacheWriteTokens {
		t.Fatalf("TokenTotalsAll[%d] = %+v, want %+v", expID, u, wantTotal)
	}

	byWorker, err := store.TokenStatsByWorker()
	if err != nil {
		t.Fatal(err)
	}
	if len(byWorker) != 2 {
		t.Fatalf("TokenStatsByWorker = %+v, want 2 workers", byWorker)
	}
	if byWorker[0].Worker != "worker-1" || byWorker[0].InputTokens != 17 || byWorker[0].OutputTokens != 7 ||
		byWorker[0].CacheReadTokens != 3 || byWorker[0].CacheWriteTokens != 3 {
		t.Fatalf("worker-1 token stats = %+v", byWorker[0])
	}
	if byWorker[1].Worker != "worker-2" || byWorker[1].InputTokens != 1 || byWorker[1].OutputTokens != 1 {
		t.Fatalf("worker-2 token stats = %+v", byWorker[1])
	}

	daily, err := d.TokenDailyAll(1)
	if err != nil {
		t.Fatal(err)
	}
	var dailyIn, dailyOut, dailyRead int
	for _, b := range daily {
		dailyIn += b.InputTokens
		dailyOut += b.OutputTokens
		dailyRead += b.CacheReadTokens
	}
	if dailyIn != 18 || dailyOut != 8 || dailyRead != 3 {
		t.Fatalf("TokenDailyAll totals = input:%d output:%d read:%d, want 18/8/3 (daily=%+v)", dailyIn, dailyOut, dailyRead, daily)
	}

	// Terminal/latest result readers stay result-only even when an attempt row
	// was written after the final result.
	latest, err := store.LatestNodeActivity(intentID, "result")
	if err != nil || latest == nil || latest.Kind != "result" || latest.Summary != "final-result" {
		t.Fatalf("LatestNodeActivity(result) = %+v, err=%v", latest, err)
	}
}
