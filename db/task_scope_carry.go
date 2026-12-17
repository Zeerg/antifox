package db

import (
	"database/sql"
	"errors"
	"fmt"
)

// exactScopeRowsSQL turns the assets of a "linked" CTE (domain, ip) into
// exact ledger rows: a host becomes a subdomain row for that host only, an
// address a single-IP row. A root domain therefore authorizes only itself,
// never its siblings. Assets with neither a domain nor an IP (apps) have no
// exact ledger form. $1 is the task id, $2 the source and $3 the reason.
const exactScopeRowsSQL = `
INSERT INTO task_scope(task_id, kind, domain, net, source, reason)
SELECT $1::bigint, 'subdomain', domain, NULL::cidr, $2::text, $3::text
FROM linked WHERE COALESCE(domain,'') <> '' AND NOT antifox_is_inet(domain)
UNION
SELECT $1::bigint, 'ip', NULL, host(addr::inet)::cidr, $2::text, $3::text
FROM (
  SELECT CASE WHEN antifox_is_inet(domain) THEN domain ELSE ip END AS addr
  FROM linked WHERE COALESCE(domain,'') = '' OR antifox_is_inet(domain)
) hosts WHERE antifox_is_inet(addr)
ON CONFLICT DO NOTHING`

// Tasks created before task_scope existed authorized their targets only
// through assets.task_ids. Their scope checks fall back to that linkage while
// the ledger is empty, so the first ledger row would otherwise drop every
// linked asset out of scope. Carrying copies the linkage into the ledger once
// per task (tasks.scope_carried). A task that already has a ledger is only
// marked: its task_ids also hold assets the ledger rejected, and copying them
// would authorize them.
const carryTaskLinkageSQL = `
WITH claimed AS (
  UPDATE tasks SET scope_carried=true WHERE id=$1 AND NOT scope_carried RETURNING id
), linked AS (
  SELECT a.domain, a.ip FROM assets a, claimed
  WHERE claimed.id = ANY(a.task_ids)
    AND NOT EXISTS (SELECT 1 FROM task_scope ts WHERE ts.task_id = claimed.id)
)` + exactScopeRowsSQL

// carryTaskLinkageTx claims the task's one-time carry and copies its linkage.
// It takes the task scope lock first, so the statement's snapshot already
// sees any ledger row a concurrent bootstrap committed, and a concurrent carry
// finds nothing left to claim. Callers must run it before writing task-linked
// assets in the same operation; otherwise those new assets and their upsert
// side effects would be carried as well.
func carryTaskLinkageTx(tx *sql.Tx, taskID int64) error {
	if _, err := lockTaskScope(tx, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(carryTaskLinkageSQL, taskID, "auto", "linked to the task through task_ids"); err != nil {
		return fmt.Errorf("carry task_ids linkage into scope for task %d: %w", taskID, err)
	}
	return nil
}

// CarryTaskLinkage copies a task's task_ids linkage into task_scope if that
// has not happened yet. insert_assets calls it before its first upsert.
func (s *AssetStore) CarryTaskLinkage(taskID int64) error {
	if taskID <= 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := carryTaskLinkageTx(tx, taskID); err != nil {
		return err
	}
	return tx.Commit()
}

// lockTaskScope serializes ledger bootstraps of one task and reports whether
// the task exists. Without it two concurrent first writers both observe an
// empty ledger and both bootstrap it.
func lockTaskScope(tx *sql.Tx, taskID int64) (bool, error) {
	var id int64
	err := tx.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR NO KEY UPDATE`, taskID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lock task %d scope: %w", taskID, err)
	}
	return true, nil
}

// insertFirstScope stores scope only if the task exists and its ledger is
// still empty.
func (s *AssetStore) insertFirstScope(scope TaskScope) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if exists, err := lockTaskScope(tx, scope.TaskID); err != nil || !exists {
		return err
	}
	var scopeRows int
	if err := tx.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, scope.TaskID).Scan(&scopeRows); err != nil {
		return fmt.Errorf("check task scope before auto-scope: %w", err)
	}
	if scopeRows > 0 {
		return nil
	}
	if err := upsertTaskScopeTx(tx, scope); err != nil {
		return err
	}
	return tx.Commit()
}
