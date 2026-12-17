package server

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"antifox/db"
	"antifox/security/audit"
)

func securityEventFilter(r *http.Request) (db.SecurityEventFilter, error) {
	q := r.URL.Query()
	f := db.SecurityEventFilter{
		TaskID: strings.TrimSpace(q.Get("task")), TraceID: strings.TrimSpace(q.Get("trace")),
		EventType: strings.TrimSpace(q.Get("type")), MinSeverity: strings.ToLower(strings.TrimSpace(q.Get("min_severity"))),
	}
	if f.EventType != "" && !audit.EventType(f.EventType).Valid() {
		return f, fmt.Errorf("unknown event type %q", f.EventType)
	}
	if f.MinSeverity != "" && !audit.Severity(f.MinSeverity).Valid() {
		return f, fmt.Errorf("unknown min_severity %q", f.MinSeverity)
	}
	var err error
	if raw := strings.TrimSpace(q.Get("before")); raw != "" {
		f.BeforeID, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || f.BeforeID < 0 {
			return f, fmt.Errorf("before must be a non-negative integer")
		}
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		f.Limit, err = strconv.Atoi(raw)
		if err != nil || f.Limit < 0 {
			return f, fmt.Errorf("limit must be a non-negative integer")
		}
	}
	return f, nil
}

// GET /api/security/events?task=&trace=&type=&min_severity=&before=&limit=
func (s *Server) secListEvents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	f, err := securityEventFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if f.Limit > 1000 {
		f.Limit = 1000
	}
	events, err := pg.ListSecurityEvents(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list security events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

// GET /api/security/tasks/{id}/timeline?limit=
func (s *Server) secTaskTimeline(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := strings.TrimSpace(r.PathValue("id"))
	if taskID == "" {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	limit := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		var err error
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 0 {
			writeErr(w, http.StatusBadRequest, "limit must be a non-negative integer")
			return
		}
	}
	events, err := pg.TaskTimeline(r.Context(), taskID, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to read task timeline")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": taskID, "events": events})
}

// GET /api/security/events/verify
func (s *Server) secVerifyChain(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	result, err := pg.VerifySecurityChain(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to verify security event chain")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// GET /api/security/events/export?format=jsonl|csv
func (s *Server) secExportEvents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	f, err := securityEventFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "jsonl"
	}
	if format != "jsonl" && format != "csv" {
		writeErr(w, http.StatusBadRequest, "format must be jsonl or csv")
		return
	}
	var out bytes.Buffer
	count, err := pg.ExportSecurityEvents(r.Context(), &out, format, f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to export security events")
		return
	}
	// Exporting the timeline is itself an auditable act. Do not silently export
	// evidence if that accountability record cannot be persisted.
	if rec := s.auditFor(); rec != nil {
		if err := rec.EmitSync(r.Context(), &audit.Event{
			TaskID: f.TaskID, Agent: "console", Type: audit.TypePolicyVerdict, Severity: audit.SeverityLow,
			Attributes: map[string]any{
				"action": "audit.export", "actor": auditActor(r), "format": format,
				"task": f.TaskID, "trace": f.TraceID, "type": f.EventType, "count": count,
			},
		}); err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to record security event export")
			return
		}
	}
	filename := "antifox-audit-" + time.Now().UTC().Format("20060102T150405Z") + "." + format
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	}
	if _, err := w.Write(out.Bytes()); err != nil {
		log.Printf("[audit] export response failed: %v", err)
	}
}

// GET /api/security/events/health
func (s *Server) secAuditHealth(w http.ResponseWriter, _ *http.Request) {
	rec := s.auditFor()
	if rec == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "stats": rec.Stats()})
}
