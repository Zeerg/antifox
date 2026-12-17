package db

import "fmt"

// RecordImportedScope records operator-imported assets as the task's first
// scope, using the same exact host and single-IP rows as the task_ids carry.
// It only bootstraps an empty ledger and otherwise writes nothing: importing
// needs asset:write, while widening an existing scope is an approval that
// goes through the task scope API. Callers carry the task's earlier task_ids
// linkage before importing, so that linkage is never taken for the import.
func (s *AssetStore) RecordImportedScope(taskID int64, assetIDs []int64) error {
	if taskID <= 0 || len(assetIDs) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if exists, err := lockTaskScope(tx, taskID); err != nil || !exists {
		return err
	}
	var scopeRows int
	if err := tx.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&scopeRows); err != nil {
		return fmt.Errorf("check task scope before import: %w", err)
	}
	if scopeRows > 0 {
		return nil
	}
	if _, err := tx.Exec(`WITH linked AS (SELECT domain, ip FROM assets WHERE id = ANY($4::bigint[]))`+exactScopeRowsSQL,
		taskID, "manual", "imported by an operator", assetIDs); err != nil {
		return fmt.Errorf("record imported scope for task %d: %w", taskID, err)
	}
	return tx.Commit()
}
