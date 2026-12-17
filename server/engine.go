package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"antifox/agent"
	"antifox/db"
	"antifox/engine/harness"
	"antifox/engine/llm"
	"antifox/intercept"
	"antifox/security/audit"
)

// model_error (provider/API failure: the LLM layer exhausted its transient
// retries, or the stream broke mid-flight). A work ending this way is neither
// "tried but unfinished" nor a real failure — it's external flakiness. Treating
// it as permanently blocked would waste an intent, so we re-run it a few extra
// times with backoff between attempts, giving the provider time to recover; a
// pause/terminate/cancel during retry yields to the corresponding branch.
const (
	modelErrorRetries      = 2               // extra retries after a model_error ending
	modelErrorRetryBackoff = 3 * time.Second // backoff before each retry

	intentRunLease             = db.DefaultIntentRunLease
	executionHeartbeatInterval = 20 * time.Second
	shutdownDrainTimeout       = 10 * time.Second
)

// expiredRunRecoveryInterval is a variable so tests can exercise the periodic
// recovery loop without waiting for the production cadence.
var expiredRunRecoveryInterval = 15 * time.Second

var errIntentRunFenced = errors.New("intent run no longer active")

func newRandomID(prefix string, n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return prefix + strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return prefix + hex.EncodeToString(b)
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type workExecution struct {
	cancel context.CancelCauseFunc
	done   chan error
	action string
}

type Engine struct {
	m        *Manager
	debounce time.Duration

	bc *Broadcaster // live activity pub/sub (SSE)

	mu      sync.RWMutex
	planner *agent.Planner
	worker  *agent.Worker
	started sync.Map // taskID -> bool, so Run is idempotent per task
	traces  sync.Map // taskID -> behavior timeline trace ID for this process run
	lastAct sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	paused  sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	// quarantineMu serializes quarantine with resume/rerun state transitions.
	// quarantined deduplicates DB writes and activity within one pause episode.
	quarantineMu sync.Mutex
	quarantined  sync.Map // taskID -> bool

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control handles are keyed by globally-unique intent id. done closes
	// the intervention wait only after the final lifecycle write has completed.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]string

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)

	// task-level timeout (see the task-timeout design doc):
	settling     sync.Map // taskID -> bool, task entered wrap-up sequence (stop dispatching/claiming intents)
	deadline     sync.Map // taskID -> int64 unix, absolute deadline (stamped at first run; 0/absent = unlimited)
	stamped      sync.Map // taskID -> bool, whether first_run_at was stamped (once per process)
	inflight     sync.Map // taskID -> *int64, count of in-flight planner.Plan + worker.Execute (for drain)
	coordStarted sync.Map // taskID -> bool, whether the deadline coordinator is running (dedup across Run/reload)
	wrapUpJudged sync.Map // taskID -> bool, the deadline wrap-up ran its final planner judgment

	// resolve, if set, returns a task's dedicated planner/worker when it pins a
	// specific LLM profile (nil,nil = use the global active pair). Set once at startup.
	resolve func(t *Task) (*agent.Planner, *agent.Worker)

	// Durable execution: a cryptographically random per-process instance id,
	// shutdown fence, per-task execution run tokens, and journal recovery loop.
	instanceID    string
	instanceOnce  sync.Once
	shuttingDown  atomic.Bool
	taskRunMu     sync.Mutex
	taskRunTokens map[string]string
	recoveryOnce  sync.Once
	// hbInterval overrides executionHeartbeatInterval in tests (0 = default).
	hbInterval time.Duration

	// completionMu serializes completion finalization/status transitions so
	// concurrent planner rounds or operator reviews never create duplicate
	// manifests or race snapshots.
	completionMu sync.Mutex
	// planOverride is a test seam replacing planner.Plan (production nil).
	planOverride func(ctx context.Context, taskID int64) (met bool, reason string, err error)
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, 0)
	n := v.(int) + 1
	e.plannerRound.Store(taskID, n)
	return n
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
func (e *Engine) Pause(taskID string) {
	e.emitTaskLifecycle(e.auditContext(taskID), taskID, audit.TypeTaskPaused, nil)
	e.pauseWithCause(taskID, agent.AbortPausedByUser)
	if _, err := e.transitionTaskStatus(taskID, []string{"running"}, "paused", "paused_by_user"); err != nil {
		log.Printf("[task %s] failed to persist paused lifecycle: %v", taskID, err)
	}
}

func (e *Engine) pauseWithCause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
}

// StopTask closes the claim barrier before cancelling execution for deletion.
func (e *Engine) StopTask(taskID string) {
	e.paused.Store(taskID, true)
	e.emitTaskLifecycle(e.auditContext(taskID), taskID, audit.TypeTaskPaused, nil)
	if _, err := e.transitionTaskStatus(taskID, []string{"running", "paused"}, "interrupted", "task_deleted"); err != nil {
		log.Printf("[task %s] failed to persist interrupted lifecycle: %v", taskID, err)
	}
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	// Wait for the cancelled planner/worker to finish its final persistence
	// before the caller deletes the exploration rows. Without this fence an
	// in-flight tool can recreate activity or graph writes after the delete.
	deadline := time.Now().Add(10 * time.Second)
	for e.inflightCount(taskID) > 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if remaining := e.inflightCount(taskID); remaining > 0 {
		log.Printf("[task %s] deletion proceeding with %d in-flight run(s) still draining", taskID, remaining)
	}
}

// cancelExec cancels a task's current per-task exec context with a named cause.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. It is serialized
// with quarantine so memory and PostgreSQL cannot settle on different states.
func (e *Engine) Resume(t *Task) {
	e.quarantineMu.Lock()
	defer e.quarantineMu.Unlock()
	e.quarantined.Delete(t.ID)
	e.paused.Delete(t.ID)
	t.setPaused(false)
	if e.m != nil && e.m.pg != nil {
		if err := e.m.SetTaskPaused(t.ID, false); err != nil {
			log.Printf("[security] failed to persist task %s resume: %v", t.ID, err)
		}
	}
	e.emitTaskLifecycle(e.auditContext(t.ID), t.ID, audit.TypeTaskResumed, nil)
	e.startTaskExecution(t)
	t.Notify()
}

// Rerun continues a stopped/finished task ("continue run"): the caller has already reset
// the task to a non-terminal status + cleared its run clock (Manager.ReactivateTask).
// Here we drop the stale deadline, ensure the planner/worker loops are alive, re-arm
// the timeout coordinator, and nudge a planning round. The exploration graph is kept.
func (e *Engine) Rerun(ctx context.Context, t *Task) {
	// Server.control holds quarantineMu around ReactivateTask + Rerun.
	e.quarantined.Delete(t.ID)
	t.setPaused(false)
	e.deadline.Delete(t.ID)     // clear stale absolute deadline (re-stamped on next run)
	e.stamped.Delete(t.ID)      // allow that re-stamp
	e.coordStarted.Delete(t.ID) // allow the deadline coordinator to re-arm below
	e.settling.Delete(t.ID)     // let the new run plan, claim and wrap up at its own deadline
	e.wrapUpJudged.Delete(t.ID)
	e.paused.Delete(t.ID)
	wasStarted := e.Started(t.ID)
	e.Run(ctx, t) // start loops if not yet running this session; else nudge
	if wasStarted {
		e.startTaskExecution(t) // install a fresh run token after terminal reactivation
	}
	e.startDeadlineCoordinator(ctx, t) // re-arm timeout timer (dedup-safe via coordStarted)
	e.emitTaskLifecycle(e.auditContext(t.ID), t.ID, audit.TypeTaskResumed, map[string]any{"reason": "rerun"})
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.isShuttingDown() {
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortShutdown)
		return c
	}
	if e.IsPaused(taskID) {
		// Never hand out a live context while paused (guards claim/Execute races).
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

func NewEngine(m *Manager) *Engine {
	return &Engine{m: m, debounce: 800 * time.Millisecond, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]string{},
		instanceID: newRandomID("antifox-", 12), taskRunTokens: map[string]string{}}
}

func (e *Engine) instanceIDValue() string {
	if e == nil {
		return ""
	}
	e.instanceOnce.Do(func() {
		if e.instanceID == "" {
			e.instanceID = newRandomID("antifox-", 12)
		}
	})
	return e.instanceID
}

func (e *Engine) isShuttingDown() bool {
	return e != nil && e.shuttingDown.Load()
}

func (e *Engine) heartbeatIntervalValue() time.Duration {
	if e != nil && e.hbInterval > 0 {
		return e.hbInterval
	}
	return executionHeartbeatInterval
}

func (e *Engine) taskToken(taskID string) string {
	if e == nil || taskID == "" {
		return ""
	}
	e.taskRunMu.Lock()
	defer e.taskRunMu.Unlock()
	return e.taskRunTokens[taskID]
}

// startTaskExecution installs a fresh task run token (fencing older goroutines)
// and marks the task running. Returns "" when no DB is attached, or the task is
// paused/terminal/shutting down.
func (e *Engine) startTaskExecution(t *Task) string {
	if e == nil || t == nil || e.m == nil || e.m.pg == nil {
		return ""
	}
	if e.IsPaused(t.ID) || isTerminalStatus(t.Status) || e.isShuttingDown() {
		return ""
	}
	// Serialize the DB token installation with the in-memory map update under the
	// same mutex so concurrent starts cannot leave DB and map with different
	// tokens. Lock order is taskRunMu -> manager.mu (BeginTaskRun), matching
	// ensureTaskExecution; no manager path acquires taskRunMu while holding m.mu.
	token := newRandomID("run-", 16)
	e.taskRunMu.Lock()
	defer e.taskRunMu.Unlock()
	ok, err := e.m.BeginTaskRun(t.ID, token)
	if err != nil {
		log.Printf("[task %s] begin durable execution failed: %v", t.ID, err)
		return ""
	}
	if !ok {
		log.Printf("[task %s] begin durable execution refused (task terminal or missing)", t.ID)
		return ""
	}
	if e.taskRunTokens == nil {
		e.taskRunTokens = map[string]string{}
	}
	e.taskRunTokens[t.ID] = token
	return token
}

// ensureTaskExecution returns the current task token, starting an execution if
// none exists (e.g. runIntent invoked outside the normal Run path).
func (e *Engine) ensureTaskExecution(t *Task) string {
	if e == nil || t == nil {
		return ""
	}
	if tok := e.taskToken(t.ID); tok != "" {
		return tok
	}
	if e.m == nil || e.m.pg == nil || e.IsPaused(t.ID) || isTerminalStatus(t.Status) || e.isShuttingDown() {
		return ""
	}
	e.taskRunMu.Lock()
	defer e.taskRunMu.Unlock()
	if tok := e.taskRunTokens[t.ID]; tok != "" {
		return tok
	}
	token := newRandomID("run-", 16)
	ok, err := e.m.BeginTaskRun(t.ID, token)
	if err != nil {
		log.Printf("[task %s] begin durable execution failed: %v", t.ID, err)
		return ""
	}
	if !ok {
		return ""
	}
	if e.taskRunTokens == nil {
		e.taskRunTokens = map[string]string{}
	}
	e.taskRunTokens[t.ID] = token
	return token
}

func (e *Engine) transitionTaskStatus(taskID string, from []string, to, reason string) (bool, error) {
	tok := e.taskToken(taskID)
	if tok == "" || e.m == nil || e.m.pg == nil {
		return false, nil
	}
	return e.m.TransitionTaskRun(taskID, from, to, reason, tok)
}

// setTaskTerminal persists a task terminal status. When a fenced token exists it
// uses TransitionTaskStatus so a stale execution cannot settle a newer run.
func (e *Engine) setTaskTerminal(taskID, status, reason string, guarded bool) (bool, error) {
	tok := e.taskToken(taskID)
	if tok != "" && e.m != nil && e.m.pg != nil {
		return e.m.TransitionTaskRun(taskID,
			[]string{"created", "running", "paused", "interrupted", "awaiting_acknowledgement"},
			status, reason, tok)
	}
	if e.m == nil || e.m.pg == nil {
		return false, nil
	}
	if guarded {
		return e.m.SetTaskStatusGuarded(taskID, status)
	}
	if err := e.m.SetTaskStatus(taskID, status); err != nil {
		return false, err
	}
	return true, nil
}

func abortEndCode(ctx context.Context, shuttingDown bool) string {
	if shuttingDown {
		return "shutdown"
	}
	if code, _, _, ok := agent.AbortReason(ctx); ok && code != "" {
		return code
	}
	return "canceled"
}

// startIntentHeartbeat renews the intent run lease and task heartbeat while a
// worker attempt is active. It stops cleanly and never heartbeats paused or
// shutting-down tasks.
func (e *Engine) startIntentHeartbeat(ctx context.Context, t *Task, run *db.IntentRun, cancel context.CancelCauseFunc) func() {
	if e == nil || t == nil || ctx == nil {
		return func() {}
	}
	interval := e.heartbeatIntervalValue()
	hbCtx, hbCancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := func() bool {
			if e.isShuttingDown() || e.IsPaused(t.ID) {
				return true
			}
			if run != nil && t.Store != nil {
				ok, err := t.Store.TouchIntentRun(run.ID, intentRunLease)
				if err != nil {
					log.Printf("[worker] task %s intent #%d run #%d lease heartbeat failed: %v", t.ID, run.IntentID, run.ID, err)
				} else if !ok {
					log.Printf("[worker] task %s intent #%d run #%d lease lost; stopping stale execution", t.ID, run.IntentID, run.ID)
					if cancel != nil {
						cancel(agent.AbortRunFenced)
					}
					return false
				}
			}
			if tok := e.taskToken(t.ID); tok != "" && e.m != nil && e.m.pg != nil {
				ok, err := e.m.HeartbeatTaskRun(t.ID, tok)
				if err != nil {
					log.Printf("[task %s] heartbeat failed: %v", t.ID, err)
				} else if !ok {
					log.Printf("[task %s] task run token fenced; stopping stale execution", t.ID)
					if cancel != nil {
						cancel(agent.AbortRunFenced)
					}
					return false
				}
			}
			return true
		}
		if !tick() {
			return
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				if !tick() {
					return
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			hbCancel()
			<-done
		})
	}
}

// startTaskHeartbeat refreshes the task heartbeat during active planner work.
func (e *Engine) startTaskHeartbeat(ctx context.Context, t *Task) func() {
	if e == nil || t == nil || ctx == nil || e.m == nil || e.m.pg == nil {
		return func() {}
	}
	interval := e.heartbeatIntervalValue()
	hbCtx, hbCancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := func() {
			if e.isShuttingDown() || e.IsPaused(t.ID) || e.isSettling(t.ID) {
				return
			}
			if tok := e.taskToken(t.ID); tok != "" {
				if _, err := e.m.HeartbeatTaskRun(t.ID, tok); err != nil {
					log.Printf("[task %s] planner heartbeat failed: %v", t.ID, err)
				}
			}
		}
		tick()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				tick()
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			hbCancel()
			<-done
		})
	}
}

// settleIntentRunState fences intent state mutations with the durable journal
// run: the journal run and intent node are settled atomically in one
// transaction, so a stale or superseded run cannot mutate a newer run's intent
// and a false result never leaves the intent state changed. A stale or
// superseded run returns errIntentRunFenced and the newer run's intent is left
// untouched. Callers without a journal run retain the legacy CAS path.
func settleIntentRunState(store *db.ExplorationStore, run *db.IntentRun, intentID int64, expected, next, journalState, endCode string) error {
	if store == nil {
		return errors.New("intent store is nil")
	}
	if run != nil {
		ok, err := store.SettleIntentRun(run.ID, journalState, endCode, intentID, next)
		if err != nil {
			return fmt.Errorf("settle intent run #%d: %w", run.ID, err)
		}
		if !ok {
			return fmt.Errorf("%w: run #%d", errIntentRunFenced, run.ID)
		}
		return nil
	}
	return transitionIntentState(store, intentID, expected, next)
}

// RecoverExpiredRuns marks expired durable intent runs interrupted, recovers
// orphaned running intents without a live lease (including legacy pre-journal
// running nodes), and nudges the affected runnable tasks. Live unexpired leases
// are left untouched by the DB recovery queries. Paused and terminal tasks are
// never activated.
func (e *Engine) RecoverExpiredRuns(ctx context.Context, now time.Time) ([]db.IntentRun, error) {
	if e == nil || e.m == nil || e.m.pg == nil || e.isShuttingDown() {
		return nil, nil
	}
	runs, err := e.m.pg.RecoverExpiredRuns(now)
	if err != nil {
		log.Printf("[recovery] expired intent run recovery failed: %v", err)
		return nil, err
	}
	orphanIntentIDs, orphanErr := e.m.pg.RecoverOrphanedRunningIntents(now)
	if orphanErr != nil {
		log.Printf("[recovery] orphaned running intent recovery failed: %v", orphanErr)
	}
	if len(runs) == 0 && len(orphanIntentIDs) == 0 {
		return runs, orphanErr
	}
	perTask := map[string]int{}
	addTask := func(expID int64) {
		t := e.m.TaskByExploration(expID)
		if t == nil {
			return
		}
		perTask[t.ID]++
	}
	for _, run := range runs {
		addTask(run.ExplorationID)
	}
	for _, intentID := range orphanIntentIDs {
		var expID int64
		if err := e.m.pg.QueryRow(`SELECT exploration_id FROM exploration_nodes WHERE id=$1`, intentID).Scan(&expID); err != nil {
			continue
		}
		addTask(expID)
	}
	for taskID, count := range perTask {
		t, ok := e.m.Task(taskID)
		if !ok || t == nil {
			continue
		}
		log.Printf("[recovery] task %s recovered %d expired/orphaned intent run(s)", t.ID, count)
		if t.isPaused() || e.IsPaused(t.ID) || isTerminalStatus(t.Status) || isTerminalStatus(e.m.TaskStatus(t.ID)) {
			continue
		}
		if e.Started(t.ID) {
			t.Notify()
			continue
		}
		if ctx != nil {
			if active := e.m.ActiveTask(); active != nil && active.ID == t.ID {
				e.Run(ctx, t)
			}
		}
	}
	return runs, orphanErr
}

// startRecoveryLoop runs one periodic expired-run recovery loop per Engine.
func (e *Engine) startRecoveryLoop(ctx context.Context) {
	if e == nil || e.m == nil || e.m.pg == nil || ctx == nil {
		return
	}
	e.recoveryOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(expiredRunRecoveryInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					_, _ = e.RecoverExpiredRuns(ctx, time.Now())
				}
			}
		}()
	})
}

// Shutdown gracefully stops this engine instance: it fences new work, interrupts
// this instance's durable intent runs with end code "shutdown", cancels active
// task execution contexts with AbortShutdown, marks running tasks interrupted,
// and waits (bounded by ctx and shutdownDrainTimeout) for in-flight work to
// finish its final lifecycle writes.
func (e *Engine) Shutdown(ctx context.Context) {
	if e == nil {
		return
	}
	e.shuttingDown.Store(true)
	if ctx == nil {
		ctx = context.Background()
	}
	if e.m != nil && e.m.pg != nil {
		if id := e.instanceIDValue(); id != "" {
			if runs, err := e.m.pg.InterruptRunsForInstance(id, "shutdown"); err != nil {
				log.Printf("[shutdown] interrupt intent runs for %s failed: %v", id, err)
			} else if len(runs) > 0 {
				log.Printf("[shutdown] interrupted %d running intent run(s) for %s", len(runs), id)
			}
		}
	}
	e.execMu.Lock()
	for _, cancel := range e.execCancel {
		if cancel != nil {
			cancel(agent.AbortShutdown)
		}
	}
	e.execMu.Unlock()

	e.taskRunMu.Lock()
	tokens := make(map[string]string, len(e.taskRunTokens))
	for id, tok := range e.taskRunTokens {
		tokens[id] = tok
	}
	e.taskRunMu.Unlock()
	if e.m != nil && e.m.pg != nil {
		for taskID, tok := range tokens {
			if ok, err := e.m.MarkTaskInterrupted(taskID, tok, "shutdown"); err != nil {
				log.Printf("[shutdown] mark task %s interrupted failed: %v", taskID, err)
			} else if ok {
				log.Printf("[shutdown] task %s marked interrupted", taskID)
			}
		}
	}

	deadline := time.Now().Add(shutdownDrainTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	for {
		drained := true
		e.inflight.Range(func(_, v any) bool {
			if ctr, ok := v.(*int64); ok && atomic.LoadInt64(ctr) > 0 {
				drained = false
				return false
			}
			return true
		})
		if drained {
			break
		}
		if !time.Now().Before(deadline) || ctx.Err() != nil {
			log.Printf("[shutdown] drain timeout with in-flight work still active")
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	e.workMu.Lock()
	e.work[intentID] = &workExecution{cancel: cancel, done: make(chan error, 1)}
	e.workMu.Unlock()
}

// detachWork removes the live control handle after Execute returns. complete
// must be called only after the final lifecycle write so delete cannot race it.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished)
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	delete(e.steerBox, intentID)
	e.steerMu.Unlock()
	if run == nil {
		return action, func(error) {}
	}
	return action, func(err error) { run.done <- err }
}

const workControlWaitTimeout = 30 * time.Second

// ControlWork requests one pause/cancel and waits until the worker has stopped
// writing. The named context cause remains authoritative if the HTTP wait ends.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("intent %d currently has no running work", intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("intent %d already has a %s intervention in progress", intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := error(agent.AbortWorkPausedByUser)
	if action == "cancel" {
		cause = agent.AbortWorkCancelledByUser
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("wait for intent %d %s: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("wait for intent %d %s: %w", intentID, action, context.DeadlineExceeded)
	}
}

func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

func transitionIntentState(store *db.ExplorationStore, intentID int64, expected, state string) error {
	changed, err := store.CompareAndSetIntentState(intentID, expected, state)
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: intent %d is no longer %s", db.ErrIntentStateConflict, intentID, expected)
	}
	return nil
}

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("steering message must not be empty")
	}
	e.workMu.Lock()
	defer e.workMu.Unlock()
	if e.work[intentID] == nil {
		return fmt.Errorf("intent %d currently has no running work (may have finished or not been claimed)", intentID)
	}
	// Keep workMu held across the enqueue. detachWork removes the work entry
	// first, so it cannot clear the queue and then race a stale append for the
	// next run of the same intent.
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	msg := q[0]
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q[1:]
	}
	return msg, true
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
type steerHooks struct {
	inner harness.HookRunner
	drain func() (string, bool)
	// nudges is shared because the harness keeps a value copy of these hooks.
	// The limit applies across the whole intent, including separate tool turns.
	nudges *atomic.Int64
	// repeat lets the harness invoke Stop on consecutive empty turns while the
	// nudge budget remains; it is cleared when an inner hook blocks or the
	// budget is exhausted.
	repeat *atomic.Bool
	limit  int
	label  string
}

const defaultEmptyTurnNudges = 2

const emptyTurnNudge = "Your previous turn contained reasoning but no visible answer and no tool call. Continue with the next concrete step now: either call the appropriate tool or state your conclusion. Do not repeat the reasoning."

// isThinkingOnlyTurn reports whether the latest assistant turn has neither
// visible text nor a tool call. Such a turn otherwise ends a worker with an empty
// result even though the model may already have chosen its next action.
func isThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if msg, ok := h.drain(); ok {
		return true, "[Planner live steering] " + msg +
			"\n(This is the planner's immediate instruction for this intent; the current tool call was not executed — adjust your next action accordingly. Where it conflicts with your current plan, this instruction wins.)", nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h steerHooks) RepeatStop() bool {
	return h.repeat != nil && h.repeat.Load()
}

func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var prevent bool
	var blocking []string
	var msg string
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// A guard's hard stop or its own continuation always takes precedence. The
	// nudge is additive only for an otherwise-normal, empty visible turn.
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || !isThinkingOnlyTurn(messages) {
		if h.repeat != nil {
			h.repeat.Store(false)
		}
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > int64(h.limit) {
		if h.repeat != nil {
			h.repeat.Store(false)
		}
		log.Printf("[work %s] thinking-only turn reached nudge limit %d; letting the run finish", h.label, h.limit)
		return prevent, blocking, msg
	}
	if h.repeat != nil {
		h.repeat.Store(true)
	}
	log.Printf("[work %s] thinking-only turn (no text, no tool call); injecting continuation %d/%d", h.label, n, h.limit)
	return false, []string{emptyTurnNudge}, ""
}

// KillWork cancels the in-flight work running intentID (planner's kill_work tool).
// The work's agent-core session honors ctx cancellation and aborts promptly.
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return fmt.Errorf("intent %d currently has no running work (may have finished or not been claimed)", intentID)
	}
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "running" forever.
		log.Printf("[activity] task %s still failing after retries, dropping the record (kind=%s tool=%s tuid=%s): %v",
			t.ID, r.Kind, r.Tool, r.ToolUseID, err)
		e.touch(t.ID)
		return
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
}

// appendActivity persists one activity row, retrying briefly on write failure.
// Concurrent planner + worker inserts into the same exploration's activity log
// occasionally fail; a couple of quick retries recover most. Crucially, every
// failure is now LOGGED (it used to be swallowed by an `if err == nil`), so the
// underlying DB error is finally visible for diagnosis.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s write succeeded on retry %d (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s write failed (attempt %d/3, worker=%s kind=%s tool=%s): %v",
			t.ID, attempt, r.Worker, r.Kind, r.Tool, err)
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

// UseLLM installs (or replaces) the LLM planner + work agent at runtime.
func (e *Engine) UseLLM(p *agent.Planner, w *agent.Worker) {
	e.mu.Lock()
	e.planner, e.worker = p, w
	e.mu.Unlock()
}

func (e *Engine) snapshot() (*agent.Planner, *agent.Worker) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.planner, e.worker
}

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
}

// snapshotFor returns the planner/worker a task should run on: the task's dedicated
// pair when it pins a specific LLM profile (via the resolver), else the global active
// pair. The resolver returning nil means "no override" (fall back to global).
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		if p, w := e.resolve(t); p != nil && w != nil {
			return p, w
		}
	}
	return e.snapshot()
}

// Ready reports whether an LLM provider is configured.
func (e *Engine) Ready() bool {
	p, w := e.snapshot()
	return p != nil && w != nil
}

// Mode reports "llm" when ready, else "idle".
func (e *Engine) Mode() string {
	if e.Ready() {
		return "llm"
	}
	return "idle"
}

// quarantineTask pauses and records a task once per quarantine episode. The
// boolean reports whether this call performed the transition.
func (e *Engine) quarantineTask(t *Task, reason string) bool {
	e.quarantineMu.Lock()
	defer e.quarantineMu.Unlock()
	if _, loaded := e.quarantined.LoadOrStore(t.ID, true); loaded {
		return false
	}
	log.Printf("[security] quarantining task %s: %s", t.ID, reason)
	e.pauseWithCause(t.ID, agent.AbortTaskQuarantined)
	if _, err := e.transitionTaskStatus(t.ID, []string{"running"}, "paused", "task_quarantined"); err != nil {
		log.Printf("[security] failed to persist task %s quarantine lifecycle: %v", t.ID, err)
	}
	t.setPaused(true)
	if e.m != nil && e.m.pg != nil {
		if err := e.m.SetTaskPaused(t.ID, true); err != nil {
			log.Printf("[security] failed to persist task %s quarantine: %v", t.ID, err)
		}
	}
	if t.Store != nil {
		e.emitActivity(t, db.Activity{Worker: "security", Kind: "quarantine", IsError: true, Summary: "Task quarantined by runtime policy", Detail: reason})
	}
	return true
}

// Run starts the planner loop + N worker loops for a task. The loops always run
// but no-op until an LLM is configured (so a task created while idle picks up
// automatically once LLM is set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) {
	if e.isShuttingDown() {
		return
	}
	t.guardOnce.Do(func() {
		if t.Guard == nil {
			return
		}
		t.Guard.WithQuarantine(func(taskID, reason string) {
			if taskID == t.ID {
				e.quarantineTask(t, reason)
			}
		})
	})
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		t.Notify() // already running — just nudge a planning round
		return
	}
	traceID := audit.NewTraceID()
	e.traces.Store(t.ID, traceID)
	ctx = audit.WithTrace(ctx, traceID)
	if !e.IsPaused(t.ID) && !isTerminalStatus(t.Status) {
		e.startTaskExecution(t)
	}
	e.emitTaskStarted(ctx, t)
	e.touch(t.ID)
	go e.plannerLoop(ctx, t)
	workers := e.m.Workers()
	for i := 0; i < workers; i++ {
		go e.workerLoop(ctx, t, fmt.Sprintf("work#%d", i+1))
	}
	e.startDeadlineCoordinator(ctx, t) // task-level timeout timer (only timeout>0; deduped)
	t.Notify()                         // kick the first planning round (acted on once LLM is ready)
}

// plannerHeartbeatInterval returns zero when heartbeat planning is disabled.
// Enabled intervals are clamped to the persisted configuration safety floor.
func plannerHeartbeatInterval(t *Task) time.Duration {
	if t == nil {
		return 0
	}
	seconds := t.heartbeatSeconds()
	if seconds <= 0 {
		return 0
	}
	if seconds < db.MinPlanHeartbeatSeconds {
		seconds = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(seconds) * time.Second
}

func resetPlannerTimer(timer *time.Timer, interval time.Duration) {
	if timer == nil || interval <= 0 {
		return
	}
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(interval)
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	var heartbeat *time.Timer
	var heartbeatC <-chan time.Time
	defer func() {
		if heartbeat != nil {
			heartbeat.Stop()
		}
	}()
	rearmHeartbeat := func() {
		nextInterval := plannerHeartbeatInterval(t)
		if nextInterval != interval {
			if heartbeat != nil {
				heartbeat.Stop()
				heartbeat = nil
				heartbeatC = nil
			}
			interval = nextInterval
		}
		if interval > 0 && heartbeat == nil {
			heartbeat = time.NewTimer(interval)
			heartbeatC = heartbeat.C
			return
		}
		resetPlannerTimer(heartbeat, interval)
	}
	rearmHeartbeat()

	runRound := func(source string) {
		// Coalesce a burst of graph deltas into one planning round.
		debounce := time.NewTimer(e.debounce)
	drain:
		for {
			select {
			case <-ctx.Done():
				debounce.Stop()
				return
			case <-t.notify:
			case <-debounce.C:
				break drain
			}
		}
		e.performPlannerRound(ctx, t, source)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			runRound("edge")
		case <-heartbeatC:
			runRound("heartbeat")
		case <-t.heartbeatConfig:
			// Configuration-only wake: rearm below without spending an LLM round.
		}
		rearmHeartbeat()
	}
}

// performPlannerRound executes one planning round. Proof-task budgets are
// reserved atomically before the model is called; exhausted budgets never call
// the model, never dispatch new intents, and resolve as inconclusive/timeout
// (or await pending operator review), never as a negative goal conclusion.
func (e *Engine) performPlannerRound(ctx context.Context, t *Task, source string) {
	planner, _ := e.snapshotFor(t)
	if planner == nil || e.IsPaused(t.ID) || isTerminalStatus(t.Status) || e.isSettling(t.ID) || e.isShuttingDown() {
		return
	}
	taskIDInt, taskIDErr := strconv.ParseInt(t.ID, 10, 64)
	if taskIDErr == nil && taskIDInt > 0 && e.m != nil && e.m.pg != nil {
		allowed, used, limit, rerr := e.m.pg.ReservePlannerRound(taskIDInt)
		if rerr != nil {
			// Budget enforcement fails closed: no model call and no new work.
			log.Printf("[planner] task %s failed to reserve planner round: %v", t.ID, rerr)
			return
		}
		if !allowed {
			log.Printf("[planner] task %s planner round budget exhausted (%d/%d); skipping model call", t.ID, used, limit)
			e.handleProofBudgetExhausted(ctx, t)
			return
		}
	}
	e.stampFirstRun(t)
	e.touch(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false)
	ectx = audit.WithSpan(ectx, audit.NewSpanID())
	ectx = intercept.WithTaskContext(ectx, t.ID, "planner", emit)
	log.Printf("[planner] task %s planning (trigger: %s)", t.ID, source)
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: fmt.Sprintf("planning round %d", e.nextPlannerRound(t.ID))})
	triggers := t.drainTriggers()
	e.incInflight(t.ID)
	stopHeartbeat := e.startTaskHeartbeat(ectx, t)
	var plannerHooks harness.HookRunner
	if t.Guard != nil {
		plannerHooks = t.Guard.Hooks()
	}
	var met bool
	var reason string
	var err error
	if e.planOverride != nil {
		met, reason, err = e.planOverride(ectx, taskIDInt)
	} else {
		met, reason, err = planner.Plan(ectx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, emit, plannerHooks)
	}
	stopHeartbeat()
	e.decInflight(t.ID)
	switch {
	case err != nil && ectx.Err() == nil:
		t.restoreTriggers(triggers)
		log.Printf("[planner] task %s planning error: %v", t.ID, err)
	case met:
		log.Printf("[planner] task %s judged goal achieved: %s", t.ID, reason)
		// Model-asserted completion is only a request to evaluate the DB
		// completion gate; it can never directly mark the task done.
		e.handlePlannerMet(ctx, t, reason)
	default:
		// Cancellation/pause/quarantine is not a completed planning round;
		// never mutate the graph after the execution context has been fenced.
		if err != nil || ectx.Err() != nil {
			t.restoreTriggers(triggers)
			log.Printf("[planner] task %s planning round canceled: %v", t.ID, context.Cause(ectx))
			break
		}
		// If the model ended an unmet, drained round without work, turn the
		// measured coverage gap into concrete work instead of silently stalling.
		// Proof tasks in final mode (budget consumed) must not dispatch new work.
		coverageAllowed := true
		if taskIDErr == nil && taskIDInt > 0 && e.m != nil && e.m.pg != nil {
			if allowed, _, gateErr := e.m.pg.CanDispatchNewWork(taskIDInt); gateErr != nil || !allowed {
				coverageAllowed = false
			}
		}
		if coverageAllowed {
			if intentID, coverageErr := agent.EnsureCoverageIntent(e.m.assets, t.Store, taskIDInt); coverageErr != nil {
				log.Printf("[planner] task %s coverage backstop failed: %v", t.ID, coverageErr)
			} else if intentID > 0 {
				log.Printf("[planner] task %s coverage backstop created intent #%d", t.ID, intentID)
			}
		}
		log.Printf("[planner] task %s planning done", t.ID)
	}
	e.touch(t.ID)
}

// stopCancelledIntent preserves the existing stopped-state settlement and emits
// the corresponding rich cancellation delta exactly once.
func stopCancelledIntent(t *Task, intent *db.Node, reason string) {
	_ = stopCancelledIntentRun(t, intent, nil, reason, "")
}

// stopCancelledIntentRun atomically settles the stopped-state journal run and
// intent node before emitting the rich cancellation delta.
func stopCancelledIntentRun(t *Task, intent *db.Node, run *db.IntentRun, reason, endCode string) bool {
	if run != nil {
		ok, err := t.Store.SettleIntentRun(run.ID, db.IntentRunInterrupted, endCode, intent.ID, "stopped")
		if err != nil {
			log.Printf("[worker] task %s intent #%d failed to settle run #%d: %v", t.ID, intent.ID, run.ID, err)
			return false
		}
		if !ok {
			log.Printf("[worker] task %s intent #%d run #%d no longer active; skipping stop settlement", t.ID, intent.ID, run.ID)
			return false
		}
	} else {
		changed, err := t.Store.CompareAndSetIntentState(intent.ID, intent.State, "stopped")
		if err != nil || !changed {
			return false
		}
	}
	var payload struct {
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal(intent.Payload, &payload)
	t.NotifyCancelled(intent.ID, payload.Summary, reason)
	return true
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, name string) {
	for {
		if e.isShuttingDown() {
			return
		}
		select {
		case <-ctx.Done():
			return
		default:
		}
		_, worker := e.snapshotFor(t)
		if worker == nil {
			if sleepCtx(ctx, 1500*time.Millisecond) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) || e.isSettling(t.ID) || isTerminalStatus(e.m.TaskStatus(t.ID)) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue
		}
		if !e.runWorkerStep(ctx, t, name, worker) {
			if sleepCtx(ctx, 800*time.Millisecond) {
				return
			}
		}
	}
}

// runWorkerStep claims and fully settles one frontier intent.
func (e *Engine) runWorkerStep(ctx context.Context, t *Task, name string, worker *agent.Worker) bool {
	intent, run := e.claimNext(t, name)
	if intent == nil {
		return false
	}
	intent.State = "running"
	if run != nil {
		log.Printf("[worker %s] task %s claimed intent #%d (run #%d attempt %d generation %d)",
			name, t.ID, intent.ID, run.ID, run.Attempt, run.Generation)
	} else {
		log.Printf("[worker %s] task %s claimed intent #%d", name, t.ID, intent.ID)
	}
	return e.runIntent(ctx, t, name, worker, intent, run, "", "")
}

// runIntent is the single execute/retry/settlement path for pool workers and
// detached human-message continuations. The intent must already be running.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, run *db.IntentRun, requestID, message string) bool {
	e.stampFirstRun(t)
	e.touch(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false)
	if ectx.Err() != nil || e.isShuttingDown() {
		code := abortEndCode(ectx, e.isShuttingDown())
		journalState := db.IntentRunInterrupted
		if code == "task_deleted" {
			journalState = db.IntentRunAbandoned
		}
		if err := settleIntentRunState(t.Store, run, intent.ID, "running", "open", journalState, code); err != nil {
			if errors.Is(err, errIntentRunFenced) {
				log.Printf("[worker %s] task %s intent #%d stale run skipped revert after claim", name, t.ID, intent.ID)
			} else {
				log.Printf("[worker %s] task %s intent #%d failed to revert after claim (%s): %v", name, t.ID, intent.ID, code, err)
			}
		}
		return true
	}
	e.ensureTaskExecution(t)

	workCtx, workCancel := context.WithCancelCause(ectx)
	e.registerWork(intent.ID, workCancel)
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = audit.WithSpan(workCtx, audit.NewSpanID())
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	hooks := steerHooks{
		inner:  t.Guard.Hooks(),
		drain:  func() (string, bool) { return e.drainSteer(iid) },
		nudges: &atomic.Int64{},
		repeat: &atomic.Bool{},
		limit:  defaultEmptyTurnNudges,
		label:  fmt.Sprintf("%s #%d", name, iid),
	}
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	var reason harness.TerminalReason
	var wrote agent.WriteCounts
	var err error
	maxAttempts := modelErrorRetries + 1
	execute := func(attempt int) {
		info := agent.RunAttemptContext{Attempt: attempt, MaxAttempts: maxAttempts}
		if run != nil {
			info.RunID, info.Generation = run.ID, run.Generation
		}
		attemptCtx := agent.WithRunAttempt(workCtx, info)
		if message != "" {
			reason, wrote, err = worker.ExecuteWithMessage(attemptCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, requestID, message)
			return
		}
		reason, wrote, err = worker.Execute(attemptCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich)
	}
	stopHeartbeat := e.startIntentHeartbeat(workCtx, t, run, workCancel)
	e.incInflight(t.ID)
	defer e.decInflight(t.ID)

	attemptsRun := 1
	execute(1)
	for attempt := 1; attempt <= modelErrorRetries &&
		reason == harness.ReasonModelError &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID) && !e.isShuttingDown(); attempt++ {
		nextAttempt := attempt + 1
		attemptsRun = nextAttempt
		runID := int64(0)
		if run != nil {
			runID = run.ID
		}
		log.Printf("[worker %s] task %s intent #%d ended model_error — retrying in %v (attempt %d/%d, run #%d)",
			name, t.ID, intent.ID, modelErrorRetryBackoff, nextAttempt, maxAttempts, runID)
		retryDetail := fmt.Sprintf("- **Attempt**: %d/%d\n- **Run**: #%d\n- **Previous terminal reason**: `model_error`\n- **Backoff**: %s\n",
			nextAttempt, maxAttempts, runID, modelErrorRetryBackoff)
		e.emitActivity(t, db.Activity{NodeID: &iid, Worker: name, Kind: "retry",
			Summary: fmt.Sprintf("retrying attempt %d/%d (run %d) after model_error in %s", nextAttempt, maxAttempts, runID, modelErrorRetryBackoff),
			Detail:  retryDetail})
		if sleepCtx(workCtx, modelErrorRetryBackoff) {
			break
		}
		execute(nextAttempt)
	}
	stopHeartbeat()

	// Capture cancellation before detachWork releases the context with its own
	// work_finished cause.
	workCause := context.Cause(workCtx)
	killed := workCtx.Err() != nil && ectx.Err() == nil
	action, completeWork := e.detachWork(intent.ID)
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	if action == "pause" || action == "cancel" {
		journalState, endCode := db.IntentRunInterrupted, "paused"
		if action == "cancel" {
			journalState, endCode = db.IntentRunAbandoned, "cancelled_by_user"
		}
		controlErr = settleIntentRunState(t.Store, run, intent.ID, "running", "paused", journalState, endCode)
		if controlErr != nil {
			if errors.Is(controlErr, errIntentRunFenced) {
				log.Printf("[worker %s] task %s intent #%d stale run skipped %s fence", name, t.ID, intent.ID, action)
			} else {
				log.Printf("[worker %s] task %s intent #%d failed to persist %s fence: %v", name, t.ID, intent.ID, action, controlErr)
			}
			return true
		}
		log.Printf("[worker %s] task %s intent #%d %s", name, t.ID, intent.ID, map[string]string{"pause": "paused", "cancel": "stopped, waiting for cancel cleanup"}[action])
		e.touch(t.ID)
		return true
	}
	if ectx.Err() != nil && (taskExecutionPaused(context.Cause(ectx)) || e.isShuttingDown()) {
		code := abortEndCode(ectx, e.isShuttingDown())
		journalState := db.IntentRunInterrupted
		if code == "task_deleted" {
			journalState = db.IntentRunAbandoned
		}
		if err := settleIntentRunState(t.Store, run, intent.ID, "running", "open", journalState, code); err != nil {
			if errors.Is(err, errIntentRunFenced) {
				log.Printf("[worker %s] task %s intent #%d stale run skipped revert on task %s", name, t.ID, intent.ID, code)
			} else {
				log.Printf("[worker %s] task %s intent #%d failed to revert on task %s: %v", name, t.ID, intent.ID, code, err)
			}
		} else {
			log.Printf("[worker %s] task %s intent #%d returned to open (%s)", name, t.ID, intent.ID, code)
		}
		return true
	}
	if ectx.Err() != nil && e.isSettling(t.ID) {
		if err := settleIntentRunState(t.Store, run, intent.ID, "running", "exhausted", db.IntentRunFinished, "task_timeout"); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist timeout settlement: %v", name, t.ID, intent.ID, err)
		} else {
			log.Printf("[worker %s] task %s intent #%d ended by task-timeout wrap-up (exhausted), wrote back %s", name, t.ID, intent.ID, wrote)
		}
		e.touch(t.ID)
		return true
	}
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if err := settleIntentRunState(t.Store, run, intent.ID, "running", "stopped", db.IntentRunInterrupted, "task_terminal"); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist terminal stop: %v", name, t.ID, intent.ID, err)
		} else {
			log.Printf("[worker %s] task %s intent #%d cancelled because the task completed (stopped)", name, t.ID, intent.ID)
		}
		e.touch(t.ID)
		return true
	}
	if killed {
		if errors.Is(workCause, agent.AbortRunFenced) {
			if err := settleIntentRunState(t.Store, run, intent.ID, "running", "open", db.IntentRunInterrupted, "run_fenced"); err != nil {
				if errors.Is(err, errIntentRunFenced) {
					log.Printf("[worker %s] task %s intent #%d fenced run skipped revert", name, t.ID, intent.ID)
				} else {
					log.Printf("[worker %s] task %s intent #%d failed to revert fenced run: %v", name, t.ID, intent.ID, err)
				}
			}
		} else if stopCancelledIntentRun(t, intent, run, "planner kill_work", abortEndCode(workCtx, false)) {
			log.Printf("[worker %s] task %s intent #%d terminated (stopped)", name, t.ID, intent.ID)
		} else {
			log.Printf("[worker %s] task %s intent #%d stop settlement skipped (stale or already changed)", name, t.ID, intent.ID)
		}
		e.touch(t.ID)
		return true
	}
	if ectx.Err() != nil {
		code := abortEndCode(ectx, e.isShuttingDown())
		if err := settleIntentRunState(t.Store, run, intent.ID, "running", "open", db.IntentRunInterrupted, code); err != nil {
			if errors.Is(err, errIntentRunFenced) {
				log.Printf("[worker %s] task %s intent #%d stale run skipped cancellation revert", name, t.ID, intent.ID)
			} else {
				log.Printf("[worker %s] task %s intent #%d failed to revert after cancellation (%s): %v", name, t.ID, intent.ID, code, err)
			}
		}
		return true
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
	}
	state := "done"
	switch {
	case err != nil || reason == harness.ReasonModelError:
		state = "blocked"
	case reason == harness.ReasonMaxTurns:
		state = "exhausted"
		log.Printf("[worker %s] intent %d hit the turn cap (exhausted), wrote back %s this run", name, intent.ID, wrote)
	case reason == harness.ReasonTimeout:
		state = "exhausted"
		log.Printf("[worker %s] intent %d ran out of time (exhausted), wrote back %s after wrap-up", name, intent.ID, wrote)
	}
	endCode := state
	if state == "blocked" {
		if reason == harness.ReasonModelError {
			endCode = "model_error"
		} else if err != nil {
			endCode = "error"
		}
	}
	if err := settleIntentRunState(t.Store, run, intent.ID, "running", state, db.IntentRunFinished, endCode); err != nil {
		if errors.Is(err, errIntentRunFenced) {
			log.Printf("[worker %s] task %s intent #%d stale run skipped terminal state %s", name, t.ID, intent.ID, state)
		} else {
			log.Printf("[worker %s] task %s intent #%d failed to persist terminal state %s: %v", name, t.ID, intent.ID, state, err)
		}
		return true
	}
	log.Printf("[worker %s] task %s intent #%d ended: %s (attempts %d, wrote back %s)", name, t.ID, intent.ID, state, attemptsRun, wrote)
	e.touch(t.ID)
	t.NotifyDone(intent.ID)
	return true
}

// runDetachedIntent continues a paused intent outside the worker pool. Winning
// paused->open CAS transfers the intent into the claim path, where ClaimIntentRun
// is the sole admission to running so the pool cannot claim it too.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message string) error {
	_, worker := e.snapshotFor(t)
	if worker == nil {
		return errors.New("worker is not ready")
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return errors.New("intent not found")
	}
	changed, err := t.Store.CompareAndSetIntentState(intentID, "paused", "open")
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: intent %d is no longer paused", db.ErrIntentStateConflict, intentID)
	}
	run, claimed, err := t.Store.ClaimIntentRun(intentID, "chat", e.instanceIDValue(), intentRunLease)
	if err != nil {
		_, _ = t.Store.CompareAndSetIntentState(intentID, "open", "paused")
		return err
	}
	if !claimed {
		return fmt.Errorf("%w: intent %d is no longer claimable", db.ErrIntentStateConflict, intentID)
	}
	node.State, node.Owner = "running", "chat"
	e.emitActivity(t, db.Activity{NodeID: &intentID, Worker: "user", Kind: "user", Summary: message, Detail: message})
	go e.runIntent(ctx, t, "chat", worker, node, run, requestID, message)
	return nil
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_user", "paused_by_orchestrator", "task_quarantined", "paused_race_guard", "task_deleted", "shutdown":
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

func (e *Engine) claimNext(t *Task, name string) (*db.Node, *db.IntentRun) {
	if e.isShuttingDown() {
		return nil, nil
	}
	fr, err := t.Store.Frontier(20)
	if err != nil {
		log.Printf("[worker %s] task %s frontier read failed: %v", name, t.ID, err)
		return nil, nil
	}
	for _, in := range fr {
		run, ok, err := t.Store.ClaimIntentRun(in.ID, name, e.instanceIDValue(), intentRunLease)
		if err != nil {
			log.Printf("[worker %s] task %s claim intent #%d failed: %v", name, t.ID, in.ID, err)
			continue
		}
		if ok {
			return in, run
		}
	}
	return nil, nil
}
