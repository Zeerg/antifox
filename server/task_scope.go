package server

import (
	"net/http"
	"strconv"
	"strings"

	"antifox/db"
)

type taskScopeEntry struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

func taskIDFromPath(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	return id, err == nil && id > 0
}

// GET /api/tasks/{id}/scope returns the durable authorized target ledger.
func (s *Server) taskScopeList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := taskIDFromPath(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	scopes, err := pg.Assets().ListTaskScope(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scope": scopes})
}

// POST /api/tasks/{id}/scope is the operator-approved path for expanding an
// authorized boundary. Agent add_task_scope calls cannot create these manual
// rows; they only bootstrap an empty scope or are rejected.
func (s *Server) taskScopeAdd(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := taskIDFromPath(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	var req struct {
		Entries []taskScopeEntry `json:"entries"`
		Kind    string           `json:"kind"`
		Value   string           `json:"value"`
		Reason  string           `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	entries := req.Entries
	if len(entries) == 0 && (strings.TrimSpace(req.Kind) != "" || strings.TrimSpace(req.Value) != "") {
		entries = []taskScopeEntry{{Kind: req.Kind, Value: req.Value}}
	}
	if len(entries) == 0 {
		writeErr(w, http.StatusBadRequest, "at least one scope entry is required")
		return
	}
	inputs := make([]db.ScopeInput, 0, len(entries))
	for _, entry := range entries {
		inputs = append(inputs, db.ScopeInput{Kind: strings.TrimSpace(entry.Kind), Value: entry.Value})
	}
	added, err := pg.Assets().AddAgentScopeBatch(taskID, inputs, req.Reason, "manual")
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"added": []db.TaskScope{}, "errors": map[string]string{"batch": err.Error()},
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"added": added})
}
