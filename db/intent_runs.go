package db

import (
	"database/sql"
	"fmt"
	"time"
)

// Intent run states recorded in the durable intent_runs journal.
const (
	IntentRunRunning     = "running"
	IntentRunFinished    = "finished"
	IntentRunInterrupted = "interrupted"
	IntentRunAbandoned   = "abandoned"
)

// DefaultIntentRunLease is used when a caller supplies a non-positive lease.
const DefaultIntentRunLease = 2 * time.Minute

// IntentRun is one durable execution attempt of an exploration intent. Only one
// row per intent may be in state=Running at a time.
type IntentRun struct {
	ID             int64      `json:"id"`
	ExplorationID  int64      `json:"exploration_id"`
	IntentID       int64      `json:"intent_id"`
	Owner          string     `json:"owner"`
	InstanceID     string     `json:"instance_id"`
	Attempt        int        `json:"attempt"`
	Generation     int64      `json:"generation"`
	State          string     `json:"state"`
	EndCode        string     `json:"end_code"`
	StartedAt      time.Time  `json:"started_at"`
	LastActivityAt time.Time  `json:"last_activity_at"`
	LeaseExpiresAt time.Time  `json:"lease_expires_at"`
	EndedAt        *time.Time `json:"ended_at,omitempty"`
}

const intentRunCols = `id, exploration_id, intent_id, owner, instance_id, attempt, generation,
state, end_code, started_at, last_activity_at, lease_expires_at, ended_at`

func scanIntentRun(sc interface{ Scan(...any) error }) (*IntentRun, error) {
	var (
		r       IntentRun
		endedAt sql.NullTime
	)
	if err := sc.Scan(&r.ID, &r.ExplorationID, &r.IntentID, &r.Owner, &r.InstanceID,
		&r.Attempt, &r.Generation, &r.State, &r.EndCode,
		&r.StartedAt, &r.LastActivityAt, &r.LeaseExpiresAt, &endedAt); err != nil {
		return nil, err
	}
	if endedAt.Valid {
		r.EndedAt = &endedAt.Time
	}
	return &r, nil
}

// ClaimIntentRun atomically claims an open intent for this exploration and
// inserts the corresponding running run row. attempt and generation increment
// monotonically per intent. Returns (nil, false, nil) when the intent is not
// open or already has a running attempt.
func (s *ExplorationStore) ClaimIntentRun(intentID int64, owner, instanceID string, lease time.Duration) (*IntentRun, bool, error) {
	return claimIntentRun(s.db, s.expID, intentID, owner, instanceID, lease)
}

// ClaimIntentRun is the DB-level variant for callers that only hold an intent
// id; the exploration id is derived from the intent node.
func (d *DB) ClaimIntentRun(intentID int64, owner, instanceID string, lease time.Duration) (*IntentRun, bool, error) {
	return claimIntentRun(d, 0, intentID, owner, instanceID, lease)
}

func claimIntentRun(d *DB, expScope, intentID int64, owner, instanceID string, lease time.Duration) (*IntentRun, bool, error) {
	if lease <= 0 {
		lease = DefaultIntentRunLease
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()

	var (
		expID int64
		state string
	)
	err = tx.QueryRow(`SELECT exploration_id, state FROM exploration_nodes
WHERE id=$1 AND kind='intent' AND ($2::bigint = 0 OR exploration_id=$2::bigint)
FOR UPDATE`, intentID, expScope).Scan(&expID, &state)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("lock intent %d for claim: %w", intentID, err)
	}
	if state != "open" {
		return nil, false, nil
	}

	var hasRunning bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM intent_runs WHERE intent_id=$1 AND state=$2)`,
		intentID, IntentRunRunning).Scan(&hasRunning); err != nil {
		return nil, false, fmt.Errorf("check active run for intent %d: %w", intentID, err)
	}
	if hasRunning {
		return nil, false, nil
	}

	var (
		attempt    int
		generation int64
	)
	if err := tx.QueryRow(`SELECT COALESCE(MAX(attempt),0)+1, COALESCE(MAX(generation),0)+1
FROM intent_runs WHERE intent_id=$1`, intentID).Scan(&attempt, &generation); err != nil {
		return nil, false, fmt.Errorf("allocate run sequence for intent %d: %w", intentID, err)
	}

	if _, err := tx.Exec(`UPDATE exploration_nodes
SET state='running', owner=$2, content_version=content_version+1,
    completed_at=NULL, delete_reason='',
    started_at=COALESCE(started_at, now()),
    last_activity_at=now(),
    attempt_count=$3
WHERE id=$1`, intentID, owner, attempt); err != nil {
		return nil, false, fmt.Errorf("claim intent %d: %w", intentID, err)
	}

	run, err := scanIntentRun(tx.QueryRow(`INSERT INTO intent_runs(
exploration_id, intent_id, owner, instance_id, attempt, generation, state,
started_at, last_activity_at, lease_expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,now(),now(),now()+make_interval(secs => $8))
RETURNING `+intentRunCols,
		expID, intentID, owner, instanceID, attempt, generation, IntentRunRunning, lease.Seconds()))
	if err != nil {
		return nil, false, fmt.Errorf("insert run for intent %d: %w", intentID, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return run, true, nil
}

func validIntentRunSettlementState(state string) bool {
	return state == IntentRunFinished || state == IntentRunInterrupted || state == IntentRunAbandoned
}

func validIntentSettlementState(state string) bool {
	switch state {
	case "open", "done", "blocked", "exhausted", "stopped", "paused":
		return true
	}
	return false
}

// SettleIntentRun atomically settles one running intent_runs row and its
// matching running exploration intent node in a single transaction. The journal
// row must still be running and belong to intentID. The node update only applies
// while the node is still running; if any precondition fails the whole
// transaction rolls back and (false, nil) is returned. This replaces the
// non-atomic FinishIntentRun + CompareAndSetIntentState sequence for engine
// settlement.
func (d *DB) SettleIntentRun(runID int64, journalState, endCode string, intentID int64, intentState string) (bool, error) {
	return settleIntentRun(d, 0, runID, journalState, endCode, intentID, intentState)
}

// SettleIntentRun is the exploration-scoped variant used by ExplorationStore.
func (s *ExplorationStore) SettleIntentRun(runID int64, journalState, endCode string, intentID int64, intentState string) (bool, error) {
	return settleIntentRun(s.db, s.expID, runID, journalState, endCode, intentID, intentState)
}

func settleIntentRun(d *DB, expScope, runID int64, journalState, endCode string, intentID int64, intentState string) (bool, error) {
	if !validIntentRunSettlementState(journalState) {
		return false, fmt.Errorf("invalid intent run settlement state %q", journalState)
	}
	if !validIntentSettlementState(intentState) {
		return false, fmt.Errorf("invalid intent settlement state %q", intentState)
	}
	if runID <= 0 || intentID <= 0 {
		return false, nil
	}
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var (
		state       string
		runIntentID int64
		runExpID    int64
	)
	err = tx.QueryRow(`SELECT state, intent_id, exploration_id
FROM intent_runs WHERE id=$1 FOR UPDATE`, runID).Scan(&state, &runIntentID, &runExpID)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lock intent run %d for settlement: %w", runID, err)
	}
	if state != IntentRunRunning || runIntentID != intentID || (expScope != 0 && runExpID != expScope) {
		return false, nil
	}

	res, err := tx.Exec(`UPDATE intent_runs
SET state=$2, end_code=$3, ended_at=now(), last_activity_at=now()
WHERE id=$1 AND state=$4`, runID, journalState, endCode, IntentRunRunning)
	if err != nil {
		return false, fmt.Errorf("settle intent run %d: %w", runID, err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return false, err
	} else if n != 1 {
		return false, nil
	}

	res, err = tx.Exec(`UPDATE exploration_nodes
SET state=$2,
    completed_at = CASE WHEN $3 THEN now() ELSE NULL END,
    delete_reason='',
    content_version=content_version+1,
    last_activity_at=now()
WHERE id=$1 AND exploration_id=$4 AND kind='intent' AND state='running'`,
		intentID, intentState, intentTerminalState(intentState), runExpID)
	if err != nil {
		return false, fmt.Errorf("settle intent %d with run %d: %w", intentID, runID, err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return false, err
	} else if n != 1 {
		return false, nil
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// RecoverOrphanedRunningIntents moves intent nodes left in state=running back
// to open when there is no live (unexpired) running intent_runs row for that
// intent. It recovers pre-journal running nodes with no journal row at all and
// nodes whose journal run was already settled (the old two-step settlement
// crash window), while leaving nodes backed by a live lease untouched. It is
// transactional and idempotent, returning the recovered intent ids.
func (d *DB) RecoverOrphanedRunningIntents(now time.Time) ([]int64, error) {
	if now.IsZero() {
		now = time.Now()
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	rows, err := tx.Query(`UPDATE exploration_nodes n
SET state='open',
    completed_at=NULL,
    delete_reason='',
    content_version=content_version+1,
    started_at=NULL,
    last_activity_at=NULL
WHERE n.kind='intent' AND n.state='running'
  AND NOT EXISTS (
      SELECT 1 FROM intent_runs r
      WHERE r.intent_id=n.id AND r.state=$1 AND r.lease_expires_at > $2
  )
RETURNING n.id`, IntentRunRunning, now)
	if err != nil {
		return nil, fmt.Errorf("recover orphaned running intents: %w", err)
	}
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// FinishIntentRun settles one running run by id. It only transitions rows still
// in state=running, so a stale or already-recovered run cannot finish a newer
// generation (or mutate a settled journal row).
func (d *DB) FinishIntentRun(runID int64, state, endCode string) (bool, error) {
	return finishIntentRun(d, 0, runID, state, endCode)
}

// FinishIntentRun is the exploration-scoped variant used by ExplorationStore.
func (s *ExplorationStore) FinishIntentRun(runID int64, state, endCode string) (bool, error) {
	return finishIntentRun(s.db, s.expID, runID, state, endCode)
}

func finishIntentRun(d *DB, expScope, runID int64, state, endCode string) (bool, error) {
	if !validIntentRunSettlementState(state) {
		return false, fmt.Errorf("invalid intent run settlement state %q", state)
	}
	res, err := d.Exec(`UPDATE intent_runs r
SET state=$2, end_code=$3, ended_at=now(), last_activity_at=now()
WHERE r.id=$1 AND r.state=$4
  AND ($5::bigint = 0 OR r.exploration_id=$5::bigint)
  AND NOT EXISTS (
      SELECT 1 FROM intent_runs n
      WHERE n.intent_id=r.intent_id AND n.state=$4 AND n.generation > r.generation
  )`, runID, state, endCode, IntentRunRunning, expScope)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// TouchIntentRun extends the lease of a running run (heartbeat). Settled or
// unknown runs are not modified.
func (d *DB) TouchIntentRun(runID int64, lease time.Duration) (bool, error) {
	return touchIntentRun(d, 0, runID, lease)
}

// TouchIntentRun is the exploration-scoped variant used by ExplorationStore.
func (s *ExplorationStore) TouchIntentRun(runID int64, lease time.Duration) (bool, error) {
	return touchIntentRun(s.db, s.expID, runID, lease)
}

func touchIntentRun(d *DB, expScope, runID int64, lease time.Duration) (bool, error) {
	if lease <= 0 {
		lease = DefaultIntentRunLease
	}
	res, err := d.Exec(`UPDATE intent_runs
SET last_activity_at=now(), lease_expires_at=now()+make_interval(secs => $2)
WHERE id=$1 AND state=$3
  AND ($4::bigint = 0 OR exploration_id=$4::bigint)`,
		runID, lease.Seconds(), IntentRunRunning, expScope)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecoverExpiredRuns marks every running run whose lease expired at or before
// now as interrupted, and requeues the corresponding intent only when the node
// still matches that exact run attempt. Idempotent and safe against newer runs.
func (d *DB) RecoverExpiredRuns(now time.Time) ([]IntentRun, error) {
	return d.settleRunningRuns(`UPDATE intent_runs
SET state=$1, end_code=$2, ended_at=now(), last_activity_at=now()
WHERE state=$3 AND lease_expires_at <= $4
RETURNING `+intentRunCols,
		IntentRunInterrupted, "lease_expired", IntentRunRunning, now)
}

// InterruptRunsForInstance performs graceful shutdown recovery for a single
// instance: every running run owned by that instance is marked interrupted and
// its matching intent is requeued. Idempotent.
func (d *DB) InterruptRunsForInstance(instanceID, endCode string) ([]IntentRun, error) {
	return d.settleRunningRuns(`UPDATE intent_runs
SET state=$1, end_code=$2, ended_at=now(), last_activity_at=now()
WHERE state=$3 AND instance_id=$4
RETURNING `+intentRunCols,
		IntentRunInterrupted, endCode, IntentRunRunning, instanceID)
}

func (d *DB) settleRunningRuns(query string, args ...any) ([]IntentRun, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	out := []IntentRun{}
	for rows.Next() {
		run, err := scanIntentRun(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, *run)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	for _, run := range out {
		if _, err := tx.Exec(`UPDATE exploration_nodes
SET state='open', completed_at=NULL, delete_reason='',
    content_version=content_version+1, last_activity_at=now()
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='running'
  AND attempt_count=$3 AND COALESCE(owner,'')=$4`,
			run.IntentID, run.ExplorationID, run.Attempt, run.Owner); err != nil {
			return nil, fmt.Errorf("requeue intent %d after run %d: %w", run.IntentID, run.ID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}
