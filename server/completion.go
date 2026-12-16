package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"antifox/agent"
	"antifox/db"
	"antifox/engagement/delivery"
)

// Deliverable snapshots live under a stable per-task directory inside the
// server/manager data directory. They are immutable copies produced by
// engagement/delivery and must survive restarts so completion manifests can be
// re-verified/retried.
func deliverableSnapshotDir(dataDir string, taskID int64) string {
	return filepath.Join(dataDir, "deliverable-snapshots", strconv.FormatInt(taskID, 10))
}

// deliverableWorkspaceRoot resolves the workspace root for one declared
// deliverable. Workers execute with their intent's dedicated RunDir as CWD and
// relative artifact paths land there, so declarations resolve against that same
// directory during both submit_deliverable hashing and finalization snapshots.
func deliverableWorkspaceRoot(dataDir string, taskID, intentID int64) string {
	return agent.RunDir(dataDir, taskID, intentID)
}

// workspaceDeliverableSnapshotter builds the worker callback against the same
// workspace root and stable per-task snapshot directory used by completion
// finalization. The snapshot destination is fixed per task (survives restarts),
// while source paths resolve inside the producing intent's RunDir.
func workspaceDeliverableSnapshotter(dataDir string) agent.DeliverableSnapshotFunc {
	return func(taskID, intentID int64, sourcePath string) (delivery.Snapshot, error) {
		if taskID <= 0 {
			return delivery.Snapshot{}, fmt.Errorf("task id is required for deliverable snapshot")
		}
		if intentID <= 0 {
			return delivery.Snapshot{}, fmt.Errorf("bound intent is required for deliverable snapshot")
		}
		workspaceRoot := deliverableWorkspaceRoot(dataDir, taskID, intentID)
		snapshotDestDir := deliverableSnapshotDir(dataDir, taskID)
		snap := agent.WorkspaceDeliverableSnapshotter(workspaceRoot, snapshotDestDir)
		return snap(taskID, intentID, sourcePath)
	}
}

// completionEvaluation is the result of an evidence-gated completion gate
// evaluation. Finalized is true only after an immutable completion manifest
// exists and the task has been transitioned to done.
type completionEvaluation struct {
	Finalized  bool
	Awaiting   bool
	ManifestID string
	Result     string
	Reason     string
	// runToken is the DB row's run_token captured at the start of finalization.
	// Every subsequent status write fences on this exact token (including the
	// empty token for legacy rows), never on Engine's in-memory map.
	runToken      string
	runTokenKnown bool
}

func completionAwaitingOperator(reason string) bool {
	r := strings.ToLower(reason)
	return strings.Contains(r, "awaiting operator approval") ||
		strings.Contains(r, "awaiting verification") ||
		strings.Contains(r, "proposed")
}

// finalizeTaskCompletion evaluates the database completion contract. Model
// output alone never finalizes a task: every goal needs an approved conclusion,
// proof-mode deliverables must be verified, and a task becomes done only after
// all declared deliverables are snapshotted/verified and the immutable
// completion manifest (stamped with completion_id/completion_result) has been
// persisted. The operation is idempotent across repeated planner rounds.
func (e *Engine) finalizeTaskCompletion(ctx context.Context, t *Task) (completionEvaluation, error) {
	var ev completionEvaluation
	if e == nil || e.m == nil || e.m.pg == nil || t == nil {
		return ev, fmt.Errorf("completion evaluation unavailable")
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return ev, fmt.Errorf("invalid task id %q", t.ID)
	}

	e.completionMu.Lock()
	defer e.completionMu.Unlock()

	pt, err := e.m.pg.GetTask(taskID)
	if err != nil {
		return ev, err
	}
	if pt == nil {
		return ev, fmt.Errorf("task %d not found", taskID)
	}
	ev.runToken, ev.runTokenKnown = pt.RunToken, true
	// If this engine still holds a different non-empty in-memory token, its
	// execution is stale relative to the persisted run token; refuse to evaluate
	// or settle a newer run. Untracked handles (empty map token) remain allowed.
	if tok := e.taskToken(t.ID); tok != "" && tok != ev.runToken {
		return ev, fmt.Errorf("task %s completion evaluation fenced: run token changed before finalization", t.ID)
	}
	// Idempotent path: a completion manifest already exists. Ensure the task is
	// done without ever creating another manifest.
	if strings.TrimSpace(pt.CompletionID) != "" {
		manifest, err := e.m.pg.GetCompletionManifest(taskID)
		if err != nil {
			return ev, err
		}
		if manifest == nil {
			return ev, fmt.Errorf("task %d has completion_id %q but no manifest", taskID, pt.CompletionID)
		}
		if pt.Status != "done" {
			if err := e.markTaskCompletionDone(t, manifest.Result, ev.runToken); err != nil {
				ev.ManifestID, ev.Result = manifest.ID, manifest.Result
				return ev, err
			}
		}
		ev.Finalized, ev.ManifestID, ev.Result = true, manifest.ID, manifest.Result
		return ev, nil
	}

	complete, result, pending, err := e.m.pg.GoalCompletionStatus(taskID)
	if err != nil {
		return ev, err
	}
	ev.Result = result
	if !complete {
		_, why, gateErr := e.m.pg.CanFinalizeTask(taskID)
		if gateErr != nil {
			return ev, gateErr
		}
		if why == "" {
			if len(pending) > 0 {
				why = fmt.Sprintf("goals without an approved conclusion: %v", pending)
			} else {
				why = "goal conclusions incomplete"
			}
		}
		ev.Awaiting = completionAwaitingOperator(why)
		ev.Reason = why
		return ev, nil
	}

	// Central coverage gate: the server finalizer (including operator
	// re-evaluation after reviews/verification) must enforce the same scoped
	// coverage requirement as the agent tools before any manifest can be created.
	if gateErr := agent.CoverageCompletionError(e.m.Assets(), e.m.pg.Exploration(pt.ExplorationID), taskID); gateErr != nil {
		ev.Awaiting = false
		ev.Reason = gateErr.Error()
		return ev, nil
	}

	ok, why, err := e.m.pg.CanFinalizeTask(taskID)
	if err != nil {
		return ev, err
	}
	if !ok {
		ev.Awaiting = completionAwaitingOperator(why)
		ev.Reason = why
		return ev, nil
	}

	files, err := e.buildCompletionFiles(taskID)
	if err != nil {
		return ev, err
	}
	manifestID, err := e.m.pg.CreateCompletionManifest(taskID, files)
	if err != nil {
		// A concurrent finalizer may have won the race; the unique completion
		// row makes the operation idempotent. Any other error (including a
		// changed verified source hash) must leave the task non-terminal.
		if strings.Contains(err.Error(), "already has a completion manifest") {
			manifest, merr := e.m.pg.GetCompletionManifest(taskID)
			if merr == nil && manifest != nil {
				manifestID, result = manifest.ID, manifest.Result
			} else {
				return ev, err
			}
		} else {
			return ev, err
		}
	}
	if err := e.markTaskCompletionDone(t, result, ev.runToken); err != nil {
		ev.ManifestID, ev.Result = manifestID, result
		return ev, err
	}
	ev.Finalized, ev.ManifestID, ev.Result = true, manifestID, result
	log.Printf("[completion] task %s completed with manifest %s (result=%s)", t.ID, manifestID, result)
	return ev, nil
}

// buildCompletionFiles converts every declared deliverable into one manifest
// row keyed by (producing_intent_id, source_path). Declarations captured with an
// immutable declaration-time snapshot are verified from the task snapshot
// directory and never read the original workspace source. Legacy declarations
// without snapshot metadata fall back to snapshotting the source file when it
// still exists; missing optional (unverified/rejected) legacy declarations are
// skipped so they cannot block non-proof completion, while a missing verified
// source is a hard error. Verified deliverables must match the DB declared hash
// and size exactly; unverified/rejected declarations are never auto-verified
// and retain their verification status.
func (e *Engine) buildCompletionFiles(taskID int64) ([]db.CompletionFile, error) {
	deliverables, err := e.m.pg.ListDeliverables(taskID)
	if err != nil {
		return nil, err
	}
	workspaceRoot := e.m.dir
	if strings.TrimSpace(workspaceRoot) == "" {
		return nil, fmt.Errorf("workspace root is unavailable for deliverable snapshots")
	}
	snapDir := deliverableSnapshotDir(workspaceRoot, taskID)
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		return nil, fmt.Errorf("create deliverable snapshot directory: %w", err)
	}

	type manifestKey struct {
		ProducingIntentID int64
		SourcePath        string
	}
	seen := map[manifestKey]bool{}
	files := make([]db.CompletionFile, 0, len(deliverables))
	for _, dl := range deliverables {
		status := dl.VerificationStatus
		switch status {
		case db.DeliverableUnverified, db.DeliverableVerified, db.DeliverableRejected:
		default:
			return nil, fmt.Errorf("deliverable %d has invalid verification status %q", dl.ID, status)
		}
		if status == db.DeliverableVerified && (dl.VerifiedSHA256 == "" || dl.VerifiedSHA256 != dl.SHA256) {
			return nil, fmt.Errorf("verified deliverable %d (%s): verified hash no longer matches declared hash", dl.ID, dl.SourcePath)
		}

		var cf db.CompletionFile
		if strings.TrimSpace(dl.SnapshotStoredPath) != "" {
			snap := delivery.Snapshot{
				SourcePath: dl.SourcePath,
				StoredPath: dl.SnapshotStoredPath,
				Size:       dl.SnapshotSize,
				SHA256:     dl.SnapshotSHA256,
			}
			if err := delivery.Verify(snap, snapDir); err != nil {
				if status == db.DeliverableVerified {
					return nil, fmt.Errorf("verify stored snapshot for verified deliverable %d (%s): %w", dl.ID, dl.SourcePath, err)
				}
				log.Printf("[completion] task %d skipping %s deliverable %d (%s): stored snapshot unavailable or invalid: %v", taskID, status, dl.ID, dl.SourcePath, err)
				continue
			}
			if status == db.DeliverableVerified {
				if snap.SHA256 != dl.SHA256 || snap.Size != dl.Size {
					return nil, fmt.Errorf("verified deliverable %d (%s) stored snapshot no longer matches declared hash/size (declared %s/%d, snapshot %s/%d)",
						dl.ID, dl.SourcePath, dl.SHA256, dl.Size, snap.SHA256, snap.Size)
				}
			}
			cf = db.CompletionFile{
				SourcePath:         dl.SourcePath,
				StoredPath:         snap.StoredPath,
				Size:               snap.Size,
				SHA256:             snap.SHA256,
				ProducingIntentID:  dl.ProducingIntentID,
				VerificationStatus: status,
			}
		} else {
			root := deliverableWorkspaceRoot(workspaceRoot, taskID, dl.ProducingIntentID)
			snap, err := delivery.Create(root, dl.SourcePath, snapDir)
			if err != nil {
				if status == db.DeliverableVerified {
					return nil, fmt.Errorf("snapshot verified deliverable %d (%s): %w", dl.ID, dl.SourcePath, err)
				}
				log.Printf("[completion] task %d skipping legacy %s deliverable %d (%s): source unavailable: %v", taskID, status, dl.ID, dl.SourcePath, err)
				continue
			}
			if err := delivery.Verify(snap, snapDir); err != nil {
				if status == db.DeliverableVerified {
					return nil, fmt.Errorf("verify snapshot for verified deliverable %d (%s): %w", dl.ID, dl.SourcePath, err)
				}
				log.Printf("[completion] task %d skipping legacy %s deliverable %d (%s): snapshot invalid: %v", taskID, status, dl.ID, dl.SourcePath, err)
				continue
			}
			if status == db.DeliverableVerified {
				if snap.SHA256 != dl.SHA256 || snap.Size != dl.Size {
					return nil, fmt.Errorf("verified source for deliverable %d (%s) no longer matches declared hash/size (declared %s/%d, actual %s/%d)",
						dl.ID, dl.SourcePath, dl.SHA256, dl.Size, snap.SHA256, snap.Size)
				}
			}
			cf = db.CompletionFile{
				SourcePath:         snap.SourcePath,
				StoredPath:         snap.StoredPath,
				Size:               snap.Size,
				SHA256:             snap.SHA256,
				ProducingIntentID:  dl.ProducingIntentID,
				VerificationStatus: status,
			}
		}
		key := manifestKey{ProducingIntentID: cf.ProducingIntentID, SourcePath: cf.SourcePath}
		if seen[key] {
			return nil, fmt.Errorf("duplicate deliverable declaration for producing intent %d source path %s", cf.ProducingIntentID, cf.SourcePath)
		}
		seen[key] = true
		files = append(files, cf)
	}
	return files, nil
}

// reflectCompletionDoneOnUntracked mirrors a done transition on a Task handle
// not registered with the manager (tests may construct such handles). Manager-
// tracked handles are already updated by TransitionTaskRun.
func (e *Engine) reflectCompletionDoneOnUntracked(t *Task) {
	e.m.mu.Lock()
	_, tracked := e.m.tasks[t.ID]
	if !tracked {
		t.Status = "done"
		if t.CompletedAt == 0 {
			t.CompletedAt = time.Now().Unix()
		}
	}
	e.m.mu.Unlock()
}

// markTaskCompletionDone transitions a task to done only after its immutable
// completion manifest exists. The fenced CAS uses the DB row's run_token
// captured at the start of the operation (including "" for legacy rows) and
// never falls back to an unfenced status update. If the CAS loses, the task is
// left non-terminal unless the DB already shows done.
func (e *Engine) markTaskCompletionDone(t *Task, result, runToken string) error {
	if e == nil || e.m == nil || e.m.pg == nil || t == nil {
		return fmt.Errorf("cannot persist task completion")
	}
	// If this engine still holds a different non-empty token, its execution is
	// stale relative to the persisted run token; refuse to settle a newer run.
	if tok := e.taskToken(t.ID); tok != "" && tok != runToken {
		return fmt.Errorf("task %s completion fenced: run token changed before settlement", t.ID)
	}
	ok, err := e.m.TransitionTaskRun(t.ID,
		[]string{"created", "running", "paused", "interrupted", "awaiting_acknowledgement", "timeout", "failed"},
		"done", "goal_met", runToken)
	if err != nil {
		return err
	}
	if ok {
		e.reflectCompletionDoneOnUntracked(t)
		return nil
	}
	taskID, perr := strconv.ParseInt(t.ID, 10, 64)
	if perr != nil {
		return fmt.Errorf("invalid task id %q", t.ID)
	}
	pt, gerr := e.m.pg.GetTask(taskID)
	if gerr != nil {
		return gerr
	}
	if pt != nil && pt.Status == "done" {
		e.reflectCompletionDoneOnUntracked(t)
		return nil
	}
	status := ""
	if pt != nil {
		status = pt.Status
	}
	return fmt.Errorf("task %s completion transition fenced: task is no longer completable (status=%q)", t.ID, status)
}

// persistCompletionPending keeps an incomplete/waiting task non-terminal and
// records the lifecycle state (running or awaiting_acknowledgement) plus the
// gating reason. Terminal, paused, or externally interrupted tasks are left
// untouched. The fenced CAS uses the DB row's run_token read at the start of
// the operation; there is no unfenced fallback.
func (e *Engine) persistCompletionPending(t *Task, awaiting bool, reason string) error {
	return e.persistCompletionPendingFenced(t, awaiting, reason, "", false)
}

func (e *Engine) persistCompletionPendingFenced(t *Task, awaiting bool, reason, runToken string, runTokenKnown bool) error {
	if e == nil || e.m == nil || e.m.pg == nil || t == nil {
		return nil
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return fmt.Errorf("invalid task id %q", t.ID)
	}
	pt, err := e.m.pg.GetTask(taskID)
	if err != nil {
		return err
	}
	if pt == nil || isTerminalStatus(pt.Status) || pt.Status == "paused" || pt.Status == "interrupted" || t.isPaused() || e.IsPaused(t.ID) {
		return nil
	}
	desired := "running"
	if awaiting {
		desired = "awaiting_acknowledgement"
	}
	if pt.Status == desired {
		return nil
	}
	if reason == "" {
		reason = "completion_pending"
	}
	token := pt.RunToken
	if runTokenKnown {
		token = runToken
	}
	if tok := e.taskToken(t.ID); tok != "" && tok != token {
		return fmt.Errorf("task %s completion pending fenced: run token changed before settlement", t.ID)
	}
	ok, err := e.m.TransitionTaskRun(t.ID, []string{"created", "running", "awaiting_acknowledgement"}, desired, reason, token)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	// Re-read: another path may have already moved the task to the desired
	// state, a terminal state, or paused/interrupted. Respect that decision
	// rather than overwriting it; otherwise report the fence failure.
	cur, gerr := e.m.pg.GetTask(taskID)
	if gerr != nil {
		return gerr
	}
	if cur != nil {
		if cur.Status == desired || isTerminalStatus(cur.Status) || cur.Status == "paused" || cur.Status == "interrupted" {
			return nil
		}
		return fmt.Errorf("task %s completion pending transition fenced (status=%q)", t.ID, cur.Status)
	}
	return fmt.Errorf("task %s completion pending transition fenced: task not found", t.ID)
}

// ReevaluateCompletion re-runs the evidence-gated completion gate for a task
// after an out-of-band operator action (conclusion review or deliverable
// verification). It never invokes the planner model and never dispatches a new
// intent: it either creates the manifest and marks the task done, or records
// the appropriate non-terminal waiting/running state. A task whose deadline
// wrap-up already made its final judgment times out instead of running again.
func (e *Engine) ReevaluateCompletion(ctx context.Context, taskID int64) error {
	if e == nil || e.m == nil || e.m.pg == nil || taskID <= 0 {
		return nil
	}
	id := strconv.FormatInt(taskID, 10)
	t, ok := e.m.Task(id)
	if !ok || t == nil {
		pt, err := e.m.pg.GetTask(taskID)
		if err != nil {
			return err
		}
		if pt == nil {
			return fmt.Errorf("task %d not found", taskID)
		}
		t = e.m.taskFromPG(pt, e.m.pg.Exploration(pt.ExplorationID))
	}
	ev, err := e.finalizeTaskCompletion(ctx, t)
	if err != nil {
		log.Printf("[completion] task %d re-evaluation failed: %v", taskID, err)
		if e.reopenedAfterWrapUp(t, "completion_failed") {
			return err
		}
		_ = e.persistCompletionPendingFenced(t, false, "completion pending: "+err.Error(), ev.runToken, ev.runTokenKnown)
		return err
	}
	if ev.Finalized {
		if ctx == nil || ctx.Err() == nil {
			e.cancelExec(t.ID, agent.AbortGoalMet)
		}
		return nil
	}
	if !ev.Awaiting && e.reopenedAfterWrapUp(t, "timeout") {
		return nil
	}
	return e.persistCompletionPendingFenced(t, ev.Awaiting, ev.Reason, ev.runToken, ev.runTokenKnown)
}

// handlePlannerMet handles the planner's model-asserted "met" outcome. The
// assertion alone cannot complete a task; only the DB completion gate plus an
// immutable manifest can transition it to done.
func (e *Engine) handlePlannerMet(ctx context.Context, t *Task, reason string) {
	if e == nil || t == nil {
		return
	}
	ev, err := e.finalizeTaskCompletion(ctx, t)
	if err != nil {
		log.Printf("[planner] task %s completion blocked (left non-terminal/retryable): %v", t.ID, err)
		if perr := e.persistCompletionPendingFenced(t, false, "completion pending: "+err.Error(), ev.runToken, ev.runTokenKnown); perr != nil {
			log.Printf("[planner] task %s failed to persist pending state: %v", t.ID, perr)
		}
		return
	}
	if ev.Finalized {
		log.Printf("[planner] task %s finalized with completion manifest %s (model reason: %s)", t.ID, ev.ManifestID, reason)
		e.cancelExec(t.ID, agent.AbortGoalMet)
		return
	}
	log.Printf("[planner] task %s model asserted met but completion gate is not satisfied: %s", t.ID, ev.Reason)
	if perr := e.persistCompletionPendingFenced(t, ev.Awaiting, ev.Reason, ev.runToken, ev.runTokenKnown); perr != nil {
		log.Printf("[planner] task %s failed to persist pending state: %v", t.ID, perr)
	}
}

// handleProofBudgetExhausted is called when ReservePlannerRound denies a round.
// It never calls the model and never records a negative goal conclusion:
// exhaustion is inconclusive. If all DB gates already pass it finalizes, if an
// operator review is pending it waits non-terminally, otherwise the task becomes
// a terminal timeout with an explicit proof-budget reason.
func (e *Engine) handleProofBudgetExhausted(ctx context.Context, t *Task) {
	if e == nil || t == nil {
		return
	}
	ev, err := e.finalizeTaskCompletion(ctx, t)
	if err != nil {
		log.Printf("[planner] task %s proof budget exhausted; completion pending: %v", t.ID, err)
		if perr := e.persistCompletionPendingFenced(t, false, "completion pending: "+err.Error(), ev.runToken, ev.runTokenKnown); perr != nil {
			log.Printf("[planner] task %s failed to persist pending state: %v", t.ID, perr)
		}
		return
	}
	if ev.Finalized {
		log.Printf("[planner] task %s proof budget exhausted but all conclusions are approved; completed with manifest %s", t.ID, ev.ManifestID)
		e.cancelExec(t.ID, agent.AbortGoalMet)
		return
	}
	if ev.Awaiting {
		log.Printf("[planner] task %s proof budget exhausted; awaiting operator action: %s", t.ID, ev.Reason)
		if perr := e.persistCompletionPendingFenced(t, true, ev.Reason, ev.runToken, ev.runTokenKnown); perr != nil {
			log.Printf("[planner] task %s failed to persist awaiting state: %v", t.ID, perr)
		}
		return
	}
	log.Printf("[planner] task %s proof budget exhausted without approved conclusions (%s): marking timeout (inconclusive)", t.ID, ev.Reason)
	won, err := e.setTaskTerminal(t.ID, "timeout", "proof_budget_exhausted", true)
	switch {
	case err != nil:
		log.Printf("[planner] task %s failed to persist proof-budget timeout: %v", t.ID, err)
	case won:
		e.cancelExec(t.ID, agent.AbortProofBudgetExhausted)
	default:
		log.Printf("[planner] task %s already terminal at proof-budget exhaustion", t.ID)
	}
}
