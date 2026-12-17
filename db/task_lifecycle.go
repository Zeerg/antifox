package db

import "fmt"

// taskTransitionTargets are the statuses a fenced lifecycle transition may
// enter. 'created' is only the initial default and is not a transition target.
func validTaskTransitionTarget(status string) bool {
	switch status {
	case "running", "paused", "interrupted", "awaiting_acknowledgement",
		"done", "failed", "timeout":
		return true
	}
	return false
}

// BeginTaskExecution marks a non-terminal task as running, stamps started_at
// once, records a fresh heartbeat, and installs runToken as the fence for this
// execution. Starting a new run replaces the old token, fencing old goroutines.
func (d *DB) BeginTaskExecution(taskID int64, runToken string) (bool, error) {
	res, err := d.Exec(`
UPDATE tasks
   SET status='running',
       run_token=$2,
       started_at=COALESCE(started_at, now()),
       heartbeat_at=now(),
       lifecycle_reason='',
       completed_at=NULL
 WHERE id=$1 AND deleted_at IS NULL
   AND status NOT IN ('done','failed','timeout')`, taskID, runToken)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// HeartbeatTask refreshes heartbeat_at only when the task is still running
// under the exact run token supplied by the caller.
func (d *DB) HeartbeatTask(taskID int64, runToken string) (bool, error) {
	res, err := d.Exec(`
UPDATE tasks
   SET heartbeat_at=now()
 WHERE id=$1 AND deleted_at IS NULL
   AND status='running' AND run_token=$2`, taskID, runToken)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// TransitionTaskStatus performs a fenced compare-and-set status transition.
// from lists the allowed current statuses; the task's run_token must match
// runToken so an old goroutine cannot mutate a newer run. Terminal entry stamps
// completed_at once; non-terminal transitions clear it.
func (d *DB) TransitionTaskStatus(taskID int64, from []string, to, reason, runToken string) (bool, error) {
	if !validTaskTransitionTarget(to) {
		return false, fmt.Errorf("invalid task status %q", to)
	}
	if len(from) == 0 {
		return false, nil
	}
	res, err := d.Exec(`
UPDATE tasks
   SET status=$3,
       lifecycle_reason=$4,
       heartbeat_at = CASE WHEN $3='running' THEN now() ELSE heartbeat_at END,
       started_at = CASE WHEN $3='running' THEN COALESCE(started_at, now()) ELSE started_at END,
       completed_at = CASE WHEN $3 IN ('done','failed','timeout')
                           THEN COALESCE(completed_at, now())
                           ELSE NULL END
 WHERE id=$1 AND deleted_at IS NULL
   AND status = ANY($2::text[])
   AND run_token=$5`, taskID, from, to, reason, runToken)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// MarkTaskInterrupted transitions a running task owned by runToken to
// interrupted with a lifecycle reason.
func (d *DB) MarkTaskInterrupted(taskID int64, runToken, reason string) (bool, error) {
	return d.TransitionTaskStatus(taskID, []string{"running"}, "interrupted", reason, runToken)
}
