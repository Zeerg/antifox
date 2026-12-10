package server

import (
	"log"
	"net/http"
	"time"
)

// Engagement-data reset (/api/settings/reset-data). The request only marks the
// reset pending and restarts the server; resetdata.ApplyPending does the wipe at
// boot. Routed under /settings, so RBAC requires config:read / config:write; the
// POST is further limited to admins.

const resetConfirmText = "RESET"

// GET /api/settings/reset-data — what a reset would delete, and its status.
func (s *Server) getResetData(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	counts, err := pg.EngagementCounts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	pending, err := pg.PendingDataReset()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	last, err := pg.LastDataResetResult()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"counts": counts, "pending": pending != nil, "last_result": last})
}

// POST /api/settings/reset-data {"confirm":"RESET"} — request a reset and restart.
func (s *Server) requestResetData(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !isAdmin(r) {
		writeErr(w, 403, "only an admin can reset engagement data")
		return
	}
	var req struct {
		Confirm string `json:"confirm"`
	}
	if err := decode(r, &req); err != nil || req.Confirm != resetConfirmText {
		writeErr(w, 400, `type "`+resetConfirmText+`" to confirm`)
		return
	}
	if pending, err := pg.PendingDataReset(); err != nil {
		writeErr(w, 500, err.Error())
		return
	} else if pending != nil {
		writeErr(w, 409, "a reset is already pending")
		return
	}
	actor := auditActor(r)
	rr, err := pg.RequestDataReset(actor)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	pg.RecordAudit(actor, "system", "reset_data_requested", "success", clientIP(r), "engagement data reset requested; restarting", nil)
	log.Printf("[reset] engagement data reset requested by %s, restarting", actor)
	writeJSON(w, 202, map[string]any{"ok": true, "requested_at": rr.At})
	go func() {
		time.Sleep(time.Second) // let the response reach the client before the listener closes
		requestRestart()
	}()
}
