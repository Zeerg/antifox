package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"antifox/agent"
	"antifox/db"
	"antifox/engine/harness"
	"antifox/intercept"
	"antifox/security/audit"
)

// Task-level timeout coordinator (see the task-timeout design doc §4/§8.5).
// Absolute wall-clock: one timer goroutine per task with a timeout; at the
// deadline it drives the ordered wrap-up sequence:
//   1. settling → 2. workers stop claiming new intents / 3. planner drops normal
//      notifies → 4. wait for in-flight workers to drain (bounded by grace) →
//   5. one final planner judgment round → 6. set terminal status (guarded)

const (
	settleDrainGrace     = 90 * time.Second // upper bound for waiting on in-flight workers to wrap up gracefully; past this → hard cancel
	deadlinePollInterval = 2 * time.Second  // poll interval while the deadline is unstamped / the LLM isn't ready
	deadlineMaxSleep     = 30 * time.Second // longest single sleep (enables periodic terminal-state re-checks)
	settleFinalizeTries  = 3                // finalization attempts after the final judgment before the task times out
)

// settleFinalizeRetryDelay is the pause between wrap-up finalization attempts
// (a var so tests can shorten it).
var settleFinalizeRetryDelay = 5 * time.Second

// ---------- settling state ----------

func (e *Engine) isSettling(taskID string) bool {
	v, _ := e.settling.Load(taskID)
	b, _ := v.(bool)
	return b
}

// markSettling flips settling on; returns true only for the first caller.
func (e *Engine) markSettling(taskID string) bool {
	_, loaded := e.settling.LoadOrStore(taskID, true)
	return !loaded
}

// ---------- in-flight counter (worker.Execute + planner.Plan), used for drain ----------

func (e *Engine) inflightCounter(taskID string) *int64 {
	v, _ := e.inflight.LoadOrStore(taskID, new(int64))
	return v.(*int64)
}
func (e *Engine) incInflight(taskID string) { atomic.AddInt64(e.inflightCounter(taskID), 1) }
func (e *Engine) decInflight(taskID string) { atomic.AddInt64(e.inflightCounter(taskID), -1) }
func (e *Engine) inflightCount(taskID string) int64 {
	return atomic.LoadInt64(e.inflightCounter(taskID))
}

// ---------- deadline ----------

// taskDeadline returns the task's absolute deadline (unix). Prefers the in-process
// map (stamped this session); falls back to the DB-loaded value (restart), seeding
// the map. 0 = no timeout / not yet stamped.
func (e *Engine) taskDeadline(t *Task) int64 {
	if v, ok := e.deadline.Load(t.ID); ok {
		return v.(int64)
	}
	// DeadlineAt is written under the manager lock (first-run stamping, rerun).
	e.m.mu.RLock()
	dl := t.DeadlineAt
	e.m.mu.RUnlock()
	if dl > 0 {
		e.deadline.Store(t.ID, dl)
		return dl
	}
	return 0
}

// stampFirstRun records first_run_at + deadline_at on the FIRST real run (LLM ready)
// of a timeout task, once per process. No-op when the task has no timeout.
func (e *Engine) stampFirstRun(t *Task) {
	if t.TimeoutSeconds <= 0 {
		return
	}
	if _, loaded := e.stamped.LoadOrStore(t.ID, true); loaded {
		return
	}
	dl, err := e.m.StampTaskFirstRun(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s first_run stamping failed: %v", t.ID, err)
		e.stamped.Delete(t.ID) // allow retry next time
		return
	}
	if dl > 0 {
		e.deadline.Store(t.ID, dl)
		log.Printf("[deadline] task %s first run, deadline %s", t.ID, time.Unix(dl, 0).Format("2006-01-02 15:04:05"))
	}
}

// clockCtx layers the task's TaskClock (absolute deadline) onto a run's context so
// worker/planner can clamp their wall-clock budget and pick per-run vs task-timeout
// wrap-up words. final marks the coordinator-driven terminal planner round.
func (e *Engine) clockCtx(base context.Context, t *Task, final bool) context.Context {
	dl := e.taskDeadline(t)
	if dl <= 0 && !final {
		return base // no timeout → unchanged behavior
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl, Final: final})
}

// ---------- coordinator ----------

// startDeadlineCoordinator launches the per-task deadline timer once (idempotent).
// Called from Run() and from the restart reload path, so non-active timeout tasks
// still get settled after their deadline even without live planner/worker loops.
func (e *Engine) startDeadlineCoordinator(ctx context.Context, t *Task) {
	if t == nil || t.TimeoutSeconds <= 0 {
		return
	}
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, true); loaded {
		return
	}
	go e.deadlineCoordinator(ctx, t)
}

// deadlineCoordinator waits until the task's absolute deadline, then runs the settle
// sequence. Absolute wall-clock: it keeps counting through pauses.
func (e *Engine) deadlineCoordinator(ctx context.Context, t *Task) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return // already finished (goals met / failed) — nothing to time out
		}
		dl := e.taskDeadline(t)
		if dl <= 0 {
			if sleepCtx(ctx, deadlinePollInterval) { // not yet stamped (task hasn't really run)
				return
			}
			continue
		}
		if remaining := time.Until(time.Unix(dl, 0)); remaining > 0 {
			nap := remaining
			if nap > deadlineMaxSleep {
				nap = deadlineMaxSleep
			}
			if sleepCtx(ctx, nap) {
				return
			}
			continue
		}
		e.settleTask(ctx, t)
		return
	}
}

// settleTask runs the ordered settle sequence once (§4 steps ①–⑥).
func (e *Engine) settleTask(ctx context.Context, t *Task) {
	if !e.markSettling(t.ID) {
		return
	}
	log.Printf("[deadline] task %s hit its timeout limit, entering wrap-up sequence", t.ID)

	// 4. Wait for in-flight workers/planner to drain (running runs enter wrap-up on
	// their own via the clamped MaxDuration); still non-empty past grace → hard-
	// cancel the task's exec ctx (settling-aware branches classify correctly).
	hardStop := time.Now().Add(settleDrainGrace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			log.Printf("[deadline] task %s drain timed out (%s), hard-cancelling in-flight runs", t.ID, settleDrainGrace)
			e.cancelExec(t.ID, agent.AbortSettleDrainTimeout)
			_ = sleepCtx(ctx, 3*time.Second) // give worker branches a moment to store/classify
			break
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			return // whole-engine shutdown
		}
	}

	// 5. one final planner round (task-timeout text, last goal judgment, no new intents).
	_ = e.runFinalPlannerRound(ctx, t)
	e.wrapUpJudged.Store(t.ID, true)

	// 6. Evidence-gated completion: only the DB gate + immutable manifest can
	// finalize a task as done. A model assertion alone is never sufficient.
	ev, ferr := e.finalizeWrapUp(ctx, t)
	if ferr != nil {
		if ctx.Err() != nil {
			// Engine shutdown: the restarted coordinator re-runs the wrap-up.
			log.Printf("[deadline] task %s finalization interrupted by shutdown: %v", t.ID, ferr)
			return
		}
		// No planner round follows the wrap-up, so a persistent snapshot or
		// manifest failure ends the run. Timeout stays completable: an operator
		// review or verification re-runs the gate and can still finalize it.
		log.Printf("[deadline] task %s finalization failed after %d attempts: %v", t.ID, settleFinalizeTries, ferr)
		e.timeoutAfterWrapUp(t, "completion_failed")
		return
	}
	if ev.Finalized {
		log.Printf("[deadline] task %s wrap-up finalized with completion manifest %s", t.ID, ev.ManifestID)
		return
	}
	if ev.Awaiting {
		// Waiting on operator review/verification: keep the task non-terminal so
		// the operator action can re-trigger completion.
		log.Printf("[deadline] task %s wrap-up awaiting operator action (%s)", t.ID, ev.Reason)
		if perr := e.persistCompletionPending(t, true, ev.Reason); perr != nil {
			log.Printf("[deadline] task %s failed to persist awaiting state: %v", t.ID, perr)
		}
		return
	}

	// Otherwise the task did not meet the evidence gate: timeout is the
	// terminal outcome (inconclusive, never a negative goal conclusion).
	e.timeoutAfterWrapUp(t, "timeout")
}

// finalizeWrapUp runs the completion gate for the wrap-up, retrying errors a
// bounded number of times because no later planner round will retry them.
func (e *Engine) finalizeWrapUp(ctx context.Context, t *Task) (completionEvaluation, error) {
	var ev completionEvaluation
	var err error
	for attempt := 1; attempt <= settleFinalizeTries; attempt++ {
		if ev, err = e.finalizeTaskCompletion(ctx, t); err == nil {
			return ev, nil
		}
		if attempt < settleFinalizeTries {
			log.Printf("[deadline] task %s finalization attempt %d failed, retrying: %v", t.ID, attempt, err)
			if sleepCtx(ctx, settleFinalizeRetryDelay) {
				return ev, err
			}
		}
	}
	return ev, err
}

// timeoutAfterWrapUp sets the guarded terminal timeout. If the normal path
// already landed done first, the guard refuses to overwrite it.
func (e *Engine) timeoutAfterWrapUp(t *Task, reason string) {
	won, err := e.setTaskTerminal(t.ID, "timeout", reason, true)
	switch {
	case err != nil:
		log.Printf("[deadline] task %s failed to set terminal status: %v", t.ID, err)
	case won:
		log.Printf("[deadline] task %s wrap-up done, terminal=timeout (%s)", t.ID, reason)
	default:
		log.Printf("[deadline] task %s already terminal at wrap-up — keeping original status", t.ID)
	}
}

// reopenedAfterWrapUp handles an operator-triggered completion re-evaluation
// that leaves a task neither done nor awaiting an operator. Once the deadline
// wrap-up has made its final judgment no planner round or timer will run for
// the task again, so it times out instead of returning to running. Reports
// whether it took over the task's state.
func (e *Engine) reopenedAfterWrapUp(t *Task, reason string) bool {
	if judged, _ := e.wrapUpJudged.Load(t.ID); judged != true {
		return false
	}
	e.timeoutAfterWrapUp(t, reason)
	return true
}

// runFinalPlannerRound drives exactly ONE terminal planner round with the
// task-timeout planner words (final goal judgment; no new intents). Waits for the
// LLM to be ready (bounded by ctx) so a completable task isn't mis-judged timeout.
func (e *Engine) runFinalPlannerRound(ctx context.Context, t *Task) (met bool) {
	planner, _ := e.snapshotFor(t)
	for planner == nil {
		if sleepCtx(ctx, deadlinePollInterval) {
			return false
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return false
		}
		planner, _ = e.snapshotFor(t)
	}
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	tTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	if tTaskID > 0 && e.m != nil && e.m.pg != nil {
		allowed, used, limit, err := e.m.pg.ReservePlannerRound(tTaskID)
		if err != nil {
			log.Printf("[deadline] task %s failed to reserve final planner round: %v", t.ID, err)
			return false
		}
		if !allowed {
			log.Printf("[deadline] task %s planner round budget exhausted (%d/%d); skipping final model call", t.ID, used, limit)
			return false
		}
	}
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: fmt.Sprintf("task-timeout wrap-up · final judgment (round %d)", e.nextPlannerRound(t.ID))})
	// standalone ctx (not on execCancel — pause/hard-cancel must not interrupt this last round), with Final injecting the task-timeout text.
	fctx := e.clockCtx(ctx, t, true)
	fctx = audit.WithSpan(fctx, audit.NewSpanID())
	fctx = intercept.WithTaskContext(fctx, t.ID, "planner", emit)
	e.incInflight(t.ID)
	var plannerHooks harness.HookRunner
	if t.Guard != nil {
		plannerHooks = t.Guard.Hooks()
	}
	var planMet bool
	var reason string
	var err error
	if e.planOverride != nil {
		planMet, reason, err = e.planOverride(fctx, tTaskID)
	} else {
		planMet, reason, err = planner.Plan(fctx, tTaskID, e.m.assets, t.Store, t.Goal, t.drainTriggers(), emit, plannerHooks)
	}
	e.decInflight(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s final planning error: %v", t.ID, err)
	} else if planMet {
		log.Printf("[deadline] task %s final judgment: goal achieved (assertion only; DB gate decides completion): %s", t.ID, reason)
	}
	return planMet
}
