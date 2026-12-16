package server

import (
	"fmt"
	"net/http"
)

// prepareImportScope checks the import's task and carries its earlier task_ids
// linkage into the scope ledger before the import links new assets, so the
// import cannot be mistaken for that linkage.
func (s *Server) prepareImportScope(taskID int64) (int, error) {
	task, err := s.m.pg.GetTask(taskID)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if task == nil {
		return http.StatusNotFound, fmt.Errorf("task %d not found", taskID)
	}
	if err := s.m.pg.Assets().CarryTaskLinkage(taskID); err != nil {
		return http.StatusInternalServerError, err
	}
	return 0, nil
}

// recordImportScope records imported assets as the task's first scope when its
// ledger is empty and returns the imported ids that are outside the scope.
func (s *Server) recordImportScope(taskID int64, ids []int64) (map[int64]bool, error) {
	as := s.m.pg.Assets()
	if err := as.RecordImportedScope(taskID, ids); err != nil {
		return nil, err
	}
	inScope, err := as.GetByIDsInScope(taskID, ids)
	if err != nil {
		return nil, fmt.Errorf("check imported assets against task %d scope: %w", taskID, err)
	}
	outside := make(map[int64]bool, len(ids))
	for _, id := range ids {
		outside[id] = true
	}
	for _, asset := range inScope {
		delete(outside, asset.ID)
	}
	return outside, nil
}
