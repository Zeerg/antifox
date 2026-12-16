package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"antifox/db"
)

const maxWorkerMessageBytes = 64 << 10

func validWorkerMessageRequestID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == ':' {
			continue
		}
		return false
	}
	return true
}

func intentSummaryOf(node *db.Node) string {
	if node == nil {
		return ""
	}
	var payload map[string]any
	if json.Unmarshal(node.Payload, &payload) == nil {
		summary, _ := payload["summary"].(string)
		return summary
	}
	return ""
}

// controlIntent pauses/resumes one worker or cancels it with soft/hard cleanup.
// Running cancellation waits for the engine's write fence before deleting data.
func (s *Server) controlIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	intentID, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || intentID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad intent id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkerMessageBytes)
	var req struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
		Mode   string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if node == nil {
		writeErr(w, http.StatusNotFound, "intent not found")
		return
	}
	if node.Kind != db.KindIntent {
		writeErr(w, http.StatusConflict, "node is not an intent")
		return
	}

	out := map[string]any{"id": intentID}
	switch req.Action {
	case "pause":
		if node.State != "running" {
			writeErr(w, http.StatusConflict, "only a running intent can be paused")
			return
		}
		if err := s.engine.ControlWork(r.Context(), intentID, "pause"); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		out["state"] = "paused"
	case "resume":
		if node.State != "paused" {
			writeErr(w, http.StatusConflict, "only a paused intent can be resumed")
			return
		}
		changed, err := t.Store.CompareAndSetIntentState(intentID, "paused", "open")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !changed {
			writeErr(w, http.StatusConflict, db.ErrIntentStateConflict.Error())
			return
		}
		t.Notify()
		out["state"] = "open"
	case "rerun":
		changed, err := t.Store.ReopenIntent(intentID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !changed {
			writeErr(w, http.StatusConflict, "only a blocked, exhausted, or stopped intent can be rerun")
			return
		}
		t.Notify()
		out["state"] = "open"
	case "cancel":
		if node.State != "running" && node.State != "paused" && node.State != "open" {
			writeErr(w, http.StatusConflict, "only an open, running, or paused intent can be cancelled")
			return
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			writeErr(w, http.StatusBadRequest, "cancel reason must not be empty")
			return
		}
		if req.Mode != "" && req.Mode != "soft" && req.Mode != "hard" {
			writeErr(w, http.StatusBadRequest, "cancel mode must be soft or hard")
			return
		}
		expectedState := node.State
		if node.State == "running" {
			if err := s.engine.ControlWork(r.Context(), intentID, "cancel"); err != nil {
				writeErr(w, http.StatusConflict, err.Error())
				return
			}
			expectedState = "paused"
		}
		// Fence the intent in a transient deleting state before cleanup. A
		// concurrent worker-message/resume can only CAS from paused, so it can
		// no longer revive the intent while cancellation is in flight.
		if err := transitionIntentState(t.Store, intentID, expectedState, "deleting"); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		summary := intentSummaryOf(node)
		deleteFailed := false
		if req.Mode == "hard" {
			cleanup, err := t.Store.CancelIntent(intentID)
			if err != nil {
				deleteFailed = true
				status := http.StatusInternalServerError
				if errors.Is(err, db.ErrEvidenceImmutable) {
					status = http.StatusConflict
				}
				writeErr(w, status, err.Error())
			} else {
				out["deleted"] = cleanup
				out["state"] = "deleted"
			}
		} else {
			if _, err := t.Store.SoftDeleteIntent(intentID, reason); err != nil {
				deleteFailed = true
				if errors.Is(err, db.ErrIntentStateConflict) {
					writeErr(w, http.StatusConflict, err.Error())
				} else {
					writeErr(w, http.StatusInternalServerError, err.Error())
				}
			} else {
				out["state"] = "deleted"
			}
		}
		if deleteFailed {
			_ = transitionIntentState(t.Store, intentID, "deleting", expectedState)
			return
		}
		t.NotifyCancelled(intentID, summary, reason)
	default:
		writeErr(w, http.StatusBadRequest, "action must be pause|resume|rerun|cancel")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// sendWorkerMessage resumes a paused intent immediately, even when every pool
// slot is busy. The worker writes the human turn through its normal transcript.
func (s *Server) sendWorkerMessage(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	intentID, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || intentID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad intent id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkerMessageBytes)
	var req struct {
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	message := strings.TrimSpace(req.Message)
	requestID := strings.TrimSpace(req.RequestID)
	if message == "" {
		writeErr(w, http.StatusBadRequest, "message must not be empty")
		return
	}
	if len([]rune(message)) > 4000 {
		writeErr(w, http.StatusBadRequest, "message must not exceed 4000 characters")
		return
	}
	if !validWorkerMessageRequestID(requestID) {
		writeErr(w, http.StatusBadRequest, "request_id must be 1-128 characters using letters, digits, -, _, ., or :")
		return
	}
	if t.isPaused() || s.engine.IsPaused(t.ID) {
		writeErr(w, http.StatusConflict, "resume the task before messaging a worker")
		return
	}
	if isTerminalStatus(t.Status) || isTerminalStatus(s.m.TaskStatus(t.ID)) {
		writeErr(w, http.StatusConflict, "a terminal task cannot accept worker messages")
		return
	}
	if s.engine.isSettling(t.ID) {
		writeErr(w, http.StatusConflict, "a settling task cannot accept worker messages")
		return
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if node == nil {
		writeErr(w, http.StatusNotFound, "intent not found")
		return
	}
	if node.Kind != db.KindIntent {
		writeErr(w, http.StatusConflict, "node is not an intent")
		return
	}
	if node.State != "paused" {
		writeErr(w, http.StatusConflict, "pause the worker intent before sending a message")
		return
	}
	if err := s.engine.runDetachedIntent(s.ctx, t, intentID, requestID, message); err != nil {
		if errors.Is(err, db.ErrIntentStateConflict) {
			writeErr(w, http.StatusConflict, err.Error())
		} else {
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": intentID, "state": "running", "accepted": true, "request_id": requestID,
	})
}
