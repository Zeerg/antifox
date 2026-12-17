package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"strings"
)

// CompletionActorFunc extracts the authenticated operator identity from a
// request. Authentication itself is owned by the caller/auth middleware; the
// completion API only consumes the resolved identity and rejects empty actors.
type CompletionActorFunc func(r *http.Request) (actor string, ok bool)

// SetCompletionChangeNotifier installs the hook invoked after an operator
// review/verification changes a task's completion inputs. A nil hook falls back
// to directly re-evaluating the task's completion gate in the engine (without a
// planner model call or new intent).
func (s *Server) SetCompletionChangeNotifier(fn func(taskID int64)) {
	if s != nil {
		s.completionChange = fn
	}
}

func (s *Server) notifyCompletionChanged(taskID int64) {
	if s == nil || taskID <= 0 {
		return
	}
	if s.completionChange != nil {
		s.completionChange(taskID)
		return
	}
	if s.engine == nil {
		return
	}
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.engine.ReevaluateCompletion(ctx, taskID); err != nil {
		log.Printf("[completion] task %d re-evaluation after operator action failed: %v", taskID, err)
	}
}

func completionActorFromAccess(r *http.Request) (string, bool) {
	acc := CurrentAccess(r)
	if acc == nil || strings.TrimSpace(acc.User.Username) == "" {
		return "", false
	}
	return strings.TrimSpace(acc.User.Username), true
}

// RegisterCompletionAPI mounts the evidence-gated completion endpoints on mux:
//
//	GET  /api/tasks/{id}/goal-conclusions
//	GET  /api/tasks/{id}/deliverables
//	POST   /api/tasks/{id}/goal-conclusions/{cid}/review
//	POST   /api/tasks/{id}/deliverables/{did}/verify
//	DELETE /api/tasks/{id}/deliverables/{did}
//	GET    /api/tasks/{id}/completion/manifest
//
// actorOf resolves the authenticated actor; nil falls back to the existing
// auth context accessor (CurrentAccess). Requests without an authenticated
// identity are rejected with 401.
func (s *Server) RegisterCompletionAPI(mux *http.ServeMux, actorOf CompletionActorFunc) {
	if mux == nil || s == nil {
		return
	}
	if actorOf == nil {
		actorOf = completionActorFromAccess
	}
	mux.HandleFunc("GET /api/tasks/{id}/goal-conclusions", func(w http.ResponseWriter, r *http.Request) {
		actor, ok := actorOf(r)
		if !ok || strings.TrimSpace(actor) == "" {
			writeErr(w, http.StatusUnauthorized, "authenticated operator identity required")
			return
		}
		s.completionListConclusions(w, r)
	})
	mux.HandleFunc("GET /api/tasks/{id}/deliverables", func(w http.ResponseWriter, r *http.Request) {
		actor, ok := actorOf(r)
		if !ok || strings.TrimSpace(actor) == "" {
			writeErr(w, http.StatusUnauthorized, "authenticated operator identity required")
			return
		}
		s.completionListDeliverables(w, r)
	})
	mux.HandleFunc("POST /api/tasks/{id}/goal-conclusions/{cid}/review", func(w http.ResponseWriter, r *http.Request) {
		actor, ok := actorOf(r)
		if !ok || strings.TrimSpace(actor) == "" {
			writeErr(w, http.StatusUnauthorized, "authenticated operator identity required")
			return
		}
		s.completionReviewGoal(w, r, strings.TrimSpace(actor))
	})
	mux.HandleFunc("POST /api/tasks/{id}/deliverables/{did}/verify", func(w http.ResponseWriter, r *http.Request) {
		actor, ok := actorOf(r)
		if !ok || strings.TrimSpace(actor) == "" {
			writeErr(w, http.StatusUnauthorized, "authenticated operator identity required")
			return
		}
		s.completionVerifyDeliverable(w, r, strings.TrimSpace(actor))
	})
	mux.HandleFunc("DELETE /api/tasks/{id}/deliverables/{did}", func(w http.ResponseWriter, r *http.Request) {
		actor, ok := actorOf(r)
		if !ok || strings.TrimSpace(actor) == "" {
			writeErr(w, http.StatusUnauthorized, "authenticated operator identity required")
			return
		}
		s.completionDeleteDeliverable(w, r)
	})
	mux.HandleFunc("GET /api/tasks/{id}/completion/manifest", func(w http.ResponseWriter, r *http.Request) {
		actor, ok := actorOf(r)
		if !ok || strings.TrimSpace(actor) == "" {
			writeErr(w, http.StatusUnauthorized, "authenticated operator identity required")
			return
		}
		s.completionGetManifest(w, r)
	})
}

func parsePathID(r *http.Request, name string) (int64, bool) {
	v := strings.TrimSpace(r.PathValue(name))
	if v == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil && n > 0
}

func completionErrorStatus(err error) int {
	if err == nil {
		return http.StatusOK
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "not found"), strings.Contains(msg, "does not belong"):
		return http.StatusNotFound
	case strings.Contains(msg, "already"), strings.Contains(msg, "only proposed"), strings.Contains(msg, "completed"):
		return http.StatusConflict
	case strings.Contains(msg, "identity is required"), strings.Contains(msg, "cannot verify their own"):
		return http.StatusForbidden
	case strings.Contains(msg, "invalid"), strings.Contains(msg, "required"):
		return http.StatusBadRequest
	default:
		return http.StatusUnprocessableEntity
	}
}

// POST /api/tasks/{id}/goal-conclusions/{cid}/review
// Body: {"approve": true|false, "note": "..."} (or {"decision":"approve|reject"}).
func (s *Server) completionReviewGoal(w http.ResponseWriter, r *http.Request, actor string) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := parsePathID(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	conclusionID, ok := parsePathID(r, "cid")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid conclusion id")
		return
	}
	var req struct {
		Approve  *bool  `json:"approve"`
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	var approve bool
	switch {
	case req.Approve != nil:
		approve = *req.Approve
	case strings.TrimSpace(req.Decision) != "":
		switch strings.ToLower(strings.TrimSpace(req.Decision)) {
		case "approve", "approved", "accept", "accepted":
			approve = true
		case "reject", "rejected", "deny", "denied":
			approve = false
		default:
			writeErr(w, http.StatusBadRequest, "invalid decision; want approve or reject")
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "approve boolean or decision is required")
		return
	}
	c, err := pg.ReviewGoalConclusion(taskID, conclusionID, approve, actor, req.Note)
	if err != nil {
		writeErr(w, completionErrorStatus(err), err.Error())
		return
	}
	// Operator review changes the completion gate (approval may complete the
	// task; rejection reopens work, or times the task out once its deadline
	// wrap-up has run). Re-evaluate completion without dispatching a new intent.
	s.notifyCompletionChanged(taskID)
	writeJSON(w, http.StatusOK, c)
}

// POST /api/tasks/{id}/deliverables/{did}/verify
// Body: {"expected_sha256": "<64 hex>"} (sha256 alias accepted).
func (s *Server) completionVerifyDeliverable(w http.ResponseWriter, r *http.Request, actor string) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := parsePathID(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	deliverableID, ok := parsePathID(r, "did")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid deliverable id")
		return
	}
	var req struct {
		ExpectedSHA256 string `json:"expected_sha256"`
		SHA256         string `json:"sha256"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	expected := strings.TrimSpace(req.ExpectedSHA256)
	if expected == "" {
		expected = strings.TrimSpace(req.SHA256)
	}
	if expected == "" {
		writeErr(w, http.StatusBadRequest, "expected_sha256 is required")
		return
	}
	verified, err := pg.VerifyDeliverable(taskID, deliverableID, actor, expected)
	if err != nil {
		writeErr(w, completionErrorStatus(err), err.Error())
		return
	}
	// Verification (or rejection on mismatch) changes the completion gate.
	s.notifyCompletionChanged(taskID)
	if !verified {
		writeJSON(w, http.StatusConflict, map[string]any{
			"verified": false, "task_id": taskID, "deliverable_id": deliverableID,
			"error": "expected hash does not match declared hash; deliverable marked rejected",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"verified": true, "task_id": taskID, "deliverable_id": deliverableID,
	})
}

// DELETE /api/tasks/{id}/deliverables/{did} removes a bad or stale deliverable
// declaration before completion and re-evaluates the task's completion gate.
func (s *Server) completionDeleteDeliverable(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := parsePathID(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	deliverableID, ok := parsePathID(r, "did")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid deliverable id")
		return
	}
	deleted, err := pg.DeleteDeliverable(taskID, deliverableID)
	if err != nil {
		writeErr(w, completionErrorStatus(err), err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "deliverable not found for task")
		return
	}
	// Removing a declaration changes the completion gate; re-evaluate without
	// dispatching a new intent.
	s.notifyCompletionChanged(taskID)
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted": true, "task_id": taskID, "deliverable_id": deliverableID,
	})
}

// GET /api/tasks/{id}/goal-conclusions lists every recorded goal conclusion
// (with immutable evidence snapshots) for operator review/inspection.
func (s *Server) completionListConclusions(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := parsePathID(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	task, err := pg.GetTask(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	conclusions, err := pg.ListGoalConclusions(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": taskID, "conclusions": conclusions})
}

// GET /api/tasks/{id}/deliverables lists every declared deliverable (including
// verification status and immutably captured snapshot metadata) for a task.
func (s *Server) completionListDeliverables(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := parsePathID(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	task, err := pg.GetTask(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	deliverables, err := pg.ListDeliverables(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": taskID, "deliverables": deliverables})
}

// GET /api/tasks/{id}/completion/manifest
func (s *Server) completionGetManifest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := parsePathID(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	manifest, err := pg.GetCompletionManifest(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if manifest == nil {
		writeErr(w, http.StatusNotFound, "completion manifest not found")
		return
	}
	writeJSON(w, http.StatusOK, manifest)
}
