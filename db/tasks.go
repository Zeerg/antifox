package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Task is a row in the task registry (1:1 with an exploration).
type Task struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"` // short task name/goal; empty = falls back to #id·description
	Description   string     `json:"description"`
	Goal          string     `json:"goal"`
	ExplorationID int64      `json:"exploration_id"`
	Status        string     `json:"status"`
	Paused        bool       `json:"paused"`
	LLMProfileID  *int64     `json:"llm_profile_id,omitempty"`
	ParentRef     string     `json:"parent_ref,omitempty"` // parent task id (orchestration spawn record; empty = top-level)
	CreatedAt     time.Time  `json:"created_at"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"` // when it entered a terminal state (done/failed/timeout); nil otherwise
	// task-level timeout (see the task-timeout design doc).
	TimeoutSeconds int        `json:"timeout_seconds"`        // 0=no limit
	FirstRunAt     *time.Time `json:"first_run_at,omitempty"` // when it first actually started running (not created_at); nil = never ran
	DeadlineAt     *time.Time `json:"deadline_at,omitempty"`  // = first_run_at + timeout_seconds; nil = unlimited or not yet run
	// Egress proxy choice: ''=follow global | 'direct'=force direct | 'proxy'=use global proxy. Sets the MITM upstream while the task runs.
	Egress string `json:"egress,omitempty"`
	// PlanHeartbeatSeconds enables timer-driven planner rounds when positive.
	// Zero (the default) disables heartbeat LLM calls.
	PlanHeartbeatSeconds int `json:"plan_heartbeat_seconds"`
	// CoverageRequired makes final goal completion depend on the scoped
	// problem-domain ledger. False (the default) keeps coverage advisory.
	CoverageRequired bool `json:"coverage_required"`
	// Truthful execution lifecycle fields (see task_lifecycle.go).
	StartedAt       *time.Time `json:"started_at,omitempty"`
	HeartbeatAt     *time.Time `json:"heartbeat_at,omitempty"`
	RunToken        string     `json:"run_token,omitempty"`
	LifecycleReason string     `json:"lifecycle_reason,omitempty"`
	// Proof contract / evidence-gated completion fields.
	TaskMode          string `json:"task_mode"`
	MaxPlannerRounds  int    `json:"max_planner_rounds"`
	PlannerRoundsUsed int    `json:"planner_rounds_used"`
	CompletionID      string `json:"completion_id,omitempty"`
	CompletionResult  string `json:"completion_result,omitempty"`
}

// IsTerminal reports whether a task status is a terminal (finished) state.
// single source of truth, replacing scattered hardcoded done/failed checks.
func IsTerminal(status string) bool {
	return status == "done" || status == "failed" || status == "timeout"
}

// CreateTask creates an exploration + task in one transaction and returns the task.
// timeoutSeconds is the task-level wall-clock budget (0 = unlimited); deadline_at is
// stamped later at first real run (see engine), not here.
func (d *DB) CreateTask(name, description, goal, egress string, llmProfileID *int64, timeoutSeconds int) (*Task, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRow(`INSERT INTO explorations(description, goal) VALUES ($1,$2) RETURNING id`, description, goal).Scan(&expID); err != nil {
		return nil, err
	}
	// origin fact: the exploration graph's root, a KindFact node (state='origin')
	// holding the original task description. Goals/intents/findings descend from
	// it, and the seeded target asset is anchored to it as lineage (the asset graph
	// is global and shared, not isolated per task). Being a fact (not a special 'begin' kind) lets every
	// intent uniformly connect to a fact node, including the first ones.
	originPayload, _ := json.Marshal(map[string]any{
		"summary":     "task origin: " + description + "; goal: " + goal,
		"description": description,
		"goal":        goal,
	})
	if _, err := tx.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'fact', $2, 0, 'origin', 'system')`, expID, string(originPayload)); err != nil {
		return nil, err
	}
	if timeoutSeconds < 0 {
		timeoutSeconds = 0
	}
	t := &Task{Name: name, Description: description, Goal: goal, ExplorationID: expID, LLMProfileID: llmProfileID, TimeoutSeconds: timeoutSeconds, Egress: egress}
	if err := tx.QueryRow(`
INSERT INTO tasks(name, description, goal, exploration_id, llm_profile_id, timeout_seconds, egress) VALUES ($1,$2,$3,$4,$5,$6,$7)
RETURNING id, status, paused, created_at`, name, description, goal, expID, llmProfileID, timeoutSeconds, egress).Scan(&t.ID, &t.Status, &t.Paused, &t.CreatedAt); err != nil {
		return nil, err
	}
	return t, tx.Commit()
}

const taskCols = `id, description, goal, exploration_id, status, paused, llm_profile_id, COALESCE(parent_ref,''), created_at, completed_at, COALESCE(timeout_seconds,0), first_run_at, deadline_at, COALESCE(name,''), COALESCE(egress,''), COALESCE(plan_heartbeat_seconds,0), COALESCE(coverage_required,false), started_at, heartbeat_at, COALESCE(run_token,''), COALESCE(lifecycle_reason,''), COALESCE(task_mode,'pentest'), COALESCE(max_planner_rounds,0), COALESCE(planner_rounds_used,0), COALESCE(completion_id,''), COALESCE(completion_result,'')`

func scanTask(sc interface{ Scan(...any) error }) (*Task, error) {
	var t Task
	if err := sc.Scan(&t.ID, &t.Description, &t.Goal, &t.ExplorationID, &t.Status, &t.Paused, &t.LLMProfileID, &t.ParentRef, &t.CreatedAt, &t.CompletedAt, &t.TimeoutSeconds, &t.FirstRunAt, &t.DeadlineAt, &t.Name, &t.Egress, &t.PlanHeartbeatSeconds, &t.CoverageRequired, &t.StartedAt, &t.HeartbeatAt, &t.RunToken, &t.LifecycleReason, &t.TaskMode, &t.MaxPlannerRounds, &t.PlannerRoundsUsed, &t.CompletionID, &t.CompletionResult); err != nil {
		return nil, err
	}
	return &t, nil
}

// SetParentRef records a task's parent task id (orchestration agent spawn_task link).
func (d *DB) SetParentRef(id int64, parentRef string) error {
	_, err := d.Exec(`UPDATE tasks SET parent_ref=NULLIF($2,'') WHERE id=$1`, id, parentRef)
	return err
}

// ListTasks returns alive tasks, newest first.
func (d *DB) ListTasks() ([]*Task, error) {
	rows, err := d.Query(`SELECT ` + taskCols + ` FROM tasks WHERE deleted_at IS NULL ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetTask returns one alive task (nil if not found/deleted).
func (d *DB) GetTask(id int64) (*Task, error) {
	t, err := scanTask(d.QueryRow(`SELECT `+taskCols+` FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id))
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return nil, nil
		}
		return nil, err
	}
	return t, nil
}

// SetPaused persists a task's paused flag.
func (d *DB) SetPaused(id int64, paused bool) error {
	_, err := d.Exec(`UPDATE tasks SET paused=$1 WHERE id=$2`, paused, id)
	return err
}

// SetStatus updates a task's lifecycle status. Entering a terminal state
// (done/failed/timeout) stamps completed_at once (COALESCE keeps the first stamp
// stable); moving back to a non-terminal state clears it, so a re-run has no stale
// finish time.
func (d *DB) SetStatus(id int64, status string) error {
	_, err := d.Exec(`
UPDATE tasks
   SET status = $1,
       completed_at = CASE WHEN $1 IN ('done','failed','timeout') THEN COALESCE(completed_at, now()) ELSE NULL END
 WHERE id = $2`, status, id)
	return err
}

// SetTerminalStatusGuarded sets a terminal status only when the task is NOT already
// terminal, so a completed↔timeout race resolves to the first writer (won=true).
// Returns won=false (no error) when another terminal status already stuck — the
// caller then leaves it alone. Non-terminal transitions / re-run still use SetStatus.
func (d *DB) SetTerminalStatusGuarded(id int64, status string) (won bool, err error) {
	res, err := d.Exec(`
UPDATE tasks
   SET status = $1,
       completed_at = COALESCE(completed_at, now())
 WHERE id = $2 AND status NOT IN ('done','failed','timeout')`, status, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// StampFirstRun records a task's first-real-run moment and computes its absolute
// deadline (= now + timeoutSeconds). Idempotent: only stamps when first_run_at is
// still NULL, so restarts / re-entries keep the original clock. timeoutSeconds<=0
// leaves deadline_at NULL (unlimited). Returns the resulting deadline (nil = unlimited/unchanged).
func (d *DB) StampFirstRun(id int64, timeoutSeconds int) (*time.Time, error) {
	var deadline *time.Time
	err := d.QueryRow(`
UPDATE tasks
   SET first_run_at = COALESCE(first_run_at, now()),
       deadline_at  = CASE
           WHEN first_run_at IS NOT NULL THEN deadline_at            -- already stamped: leave it
           WHEN $2 > 0 THEN now() + make_interval(secs => $2)
           ELSE NULL END
 WHERE id = $1
 RETURNING deadline_at`, id, timeoutSeconds).Scan(&deadline)
	return deadline, err
}

// ReactivateTask brings a stopped/finished task back to a runnable state for a
// "continue run" (re-run): clears the terminal finish time AND resets the run clock
// (first_run_at/deadline_at) so a timeout task doesn't immediately re-timeout.
// The exploration graph (findings/facts/assets) is untouched — the run continues.
func (d *DB) ReactivateTask(id int64) error {
	_, err := d.Exec(`UPDATE tasks
	   SET status='running', completed_at=NULL, first_run_at=NULL, deadline_at=NULL
	 WHERE id=$1`, id)
	return err
}

// UpdateTask edits a task's user-editable fields (no delete-recreate). name/description/goal
// take effect on the next planning round (goal is read live by the planner); a
// changed goal does NOT auto re-decompose — it steers subsequent planning.
func (d *DB) UpdateTask(id int64, name, description, goal, egress string, timeoutSeconds int, llmProfileID *int64) error {
	if timeoutSeconds < 0 {
		timeoutSeconds = 0
	}
	_, err := d.Exec(`UPDATE tasks
	   SET name=$2, description=$3, goal=$4, timeout_seconds=$5, llm_profile_id=$6, egress=$7
	 WHERE id=$1`, id, name, description, goal, timeoutSeconds, llmProfileID, egress)
	return err
}

// MinPlanHeartbeatSeconds is the shortest enabled heartbeat interval. It keeps
// an accidental configuration from turning periodic planning into an LLM spin loop.
const MinPlanHeartbeatSeconds = 60

// SetPlanHeartbeatSeconds persists the optional planner heartbeat. Zero disables
// it. Enabled intervals below the safety floor are raised to that floor.
func (d *DB) SetPlanHeartbeatSeconds(id int64, seconds int) error {
	if seconds < 0 {
		seconds = 0
	}
	if seconds > 0 && seconds < MinPlanHeartbeatSeconds {
		seconds = MinPlanHeartbeatSeconds
	}
	_, err := d.Exec(`UPDATE tasks SET plan_heartbeat_seconds=$2 WHERE id=$1`, id, seconds)
	return err
}

// SetCoverageRequired controls whether final goal completion requires the full
// scoped problem-domain ledger. Advisory coverage remains visible either way.
func (d *DB) SetCoverageRequired(id int64, required bool) error {
	_, err := d.Exec(`UPDATE tasks SET coverage_required=$2 WHERE id=$1`, id, required)
	return err
}

// TaskCoverageRequired reports whether the task opted into strict coverage.
func (s *AssetStore) TaskCoverageRequired(taskID int64) (bool, error) {
	var required bool
	err := s.db.QueryRow(`SELECT COALESCE(coverage_required,false) FROM tasks WHERE id=$1`, taskID).Scan(&required)
	return required, err
}

// DeleteTask hard-deletes a task and its exploration subgraph (nodes/edges/
// activity via ON DELETE CASCADE). The task row is removed first so the
// ON DELETE RESTRICT on tasks.exploration_id does not block the exploration delete.
// Global assets are NOT touched.
func (d *DB) DeleteTask(id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, id).Scan(&expID); err != nil {
		if err.Error() == "sql: no rows in result set" {
			return nil // already gone
		}
		return err
	}
	if _, err := tx.Exec(`DELETE FROM tasks WHERE id=$1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		return err
	}
	return tx.Commit()
}

// Task execution modes. Pentest/legacy keep the historical unlimited planner
// behavior; proof tasks use an explicit planner-round budget and deliverable
// verification gate.
const (
	TaskModePentest = "pentest"
	TaskModeLegacy  = "legacy"
	TaskModeProof   = "proof"
)

func validTaskMode(mode string) bool {
	return mode == TaskModePentest || mode == TaskModeLegacy || mode == TaskModeProof
}

// ErrProofContractFrozen is returned when an already-started proof task's
// contract would be weakened (mode changed away from proof or round budget cut
// below the rounds already consumed).
var ErrProofContractFrozen = errors.New("proof contract is frozen after execution started")

// SetTaskProofContract validates and persists a task's execution mode and planner
// round budget. Proof mode requires a positive budget; pentest/legacy retain
// unlimited semantics (max rounds reset to 0, meaning unlimited). Once a proof
// task has started executing, its mode cannot leave proof and its budget cannot
// be reduced below planner_rounds_used; increasing the budget remains allowed.
func (d *DB) SetTaskProofContract(taskID int64, mode string, maxRounds int) (bool, error) {
	if !validTaskMode(mode) {
		return false, fmt.Errorf("invalid task mode %q (want pentest, legacy, or proof)", mode)
	}
	if maxRounds < 0 {
		return false, fmt.Errorf("max planner rounds must be >= 0")
	}
	if mode == TaskModeProof && maxRounds <= 0 {
		return false, fmt.Errorf("proof mode requires max planner rounds > 0")
	}
	limit := maxRounds
	if mode != TaskModeProof {
		limit = 0
	}
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var (
		currentMode string
		startedAt   *time.Time
		roundsUsed  int
	)
	err = tx.QueryRow(`
SELECT COALESCE(task_mode,'pentest'), started_at, COALESCE(planner_rounds_used,0)
FROM tasks
WHERE id=$1 AND deleted_at IS NULL AND COALESCE(completion_id,'')=''
FOR UPDATE`, taskID).Scan(&currentMode, &startedAt, &roundsUsed)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if currentMode == TaskModeProof && startedAt != nil {
		if mode != TaskModeProof {
			return false, fmt.Errorf("%w: cannot change mode from proof to %s", ErrProofContractFrozen, mode)
		}
		if limit < roundsUsed {
			return false, fmt.Errorf("%w: max planner rounds %d is below planner rounds already used %d", ErrProofContractFrozen, limit, roundsUsed)
		}
	}
	res, err := tx.Exec(`
UPDATE tasks
   SET task_mode=$2, max_planner_rounds=$3
 WHERE id=$1`, taskID, mode, limit)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n != 1 {
		return false, nil
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// ReservePlannerRound atomically consumes one planner round from a proof task's
// budget. Legacy/pentest tasks remain allowed without incrementing a counter.
// Callers must not dispatch new work when allowed is false.
func (d *DB) ReservePlannerRound(taskID int64) (allowed bool, used, limit int, err error) {
	uerr := d.QueryRow(`
UPDATE tasks
   SET planner_rounds_used = planner_rounds_used + 1
 WHERE id=$1 AND deleted_at IS NULL
   AND COALESCE(completion_id,'')=''
   AND task_mode='proof' AND max_planner_rounds > 0
   AND planner_rounds_used < max_planner_rounds
RETURNING planner_rounds_used, max_planner_rounds`, taskID).Scan(&used, &limit)
	if uerr == nil {
		return true, used, limit, nil
	}
	if uerr.Error() != "sql: no rows in result set" {
		return false, 0, 0, uerr
	}
	var mode, completionID string
	var usedNow, limitNow int
	err = d.QueryRow(`SELECT COALESCE(task_mode,'pentest'), COALESCE(planner_rounds_used,0), COALESCE(max_planner_rounds,0), COALESCE(completion_id,'')
FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&mode, &usedNow, &limitNow, &completionID)
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return false, 0, 0, fmt.Errorf("task %d not found", taskID)
		}
		return false, 0, 0, err
	}
	if completionID != "" {
		return false, usedNow, limitNow, nil
	}
	if mode != TaskModeProof || limitNow <= 0 {
		// Legacy/pentest: allowed, no count is consumed.
		return true, usedNow, limitNow, nil
	}
	return false, usedNow, limitNow, nil
}

// CanDispatchNewWork reports whether a task may still create new exploration
// intents. Proof tasks whose planner-round budget is fully consumed enter final
// judgment mode: only goal conclusions using existing evidence are allowed.
// Completed tasks never accept new work.
func (d *DB) CanDispatchNewWork(taskID int64) (bool, string, error) {
	var mode string
	var used, limit int
	var completionID string
	err := d.QueryRow(`SELECT COALESCE(task_mode,'pentest'), COALESCE(planner_rounds_used,0),
       COALESCE(max_planner_rounds,0), COALESCE(completion_id,'')
FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&mode, &used, &limit, &completionID)
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return false, "task not found", nil
		}
		return false, "", err
	}
	if completionID != "" {
		return false, "task completion manifest already exists", nil
	}
	if mode == TaskModeProof && limit > 0 && used >= limit {
		return false, fmt.Sprintf("planner round budget exhausted (%d/%d): final mode allows only evidence-based goal conclusions, not new intents", used, limit), nil
	}
	return true, "", nil
}
