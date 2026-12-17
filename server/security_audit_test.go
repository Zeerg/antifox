package server

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"antifox/security/audit"
)

func TestSecurityAuditAPIAndExports(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer m.Close()
	if m.audit == nil {
		t.Fatal("behavior recorder is not wired")
	}
	s := &Server{m: m}
	taskID := fmt.Sprintf("server-audit-%d", time.Now().UnixNano())
	traceID := audit.NewTraceID()
	ctx := audit.WithTrace(t.Context(), traceID)
	m.audit.Emit(ctx, &audit.Event{
		TaskID: taskID, Agent: "worker", Type: audit.TypeToolAllowed,
		Attributes: map[string]any{"tool": "Bash"},
	})
	if err := m.audit.EmitSync(ctx, &audit.Event{
		TaskID: taskID, Agent: "worker", Type: audit.TypeToolBlocked, Severity: audit.SeverityHigh,
		Attributes: map[string]any{"tool": "Bash", "authorization": "Bearer server-test-secret"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.audit.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	s.secListEvents(w, httptest.NewRequest(http.MethodGet, "/api/security/events?task="+taskID, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", w.Code, w.Body)
	}
	var list struct {
		Events []struct {
			TraceID    string          `json:"trace_id"`
			Attributes json.RawMessage `json:"attributes"`
		} `json:"events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list.Events) != 2 {
		t.Fatalf("list events=%d err=%v", len(list.Events), err)
	}
	for _, event := range list.Events {
		if event.TraceID != traceID || strings.Contains(string(event.Attributes), "server-test-secret") {
			t.Fatalf("list correlation/redaction failed: %+v", event)
		}
	}

	r := httptest.NewRequest(http.MethodGet, "/api/security/tasks/"+taskID+"/timeline", nil)
	r.SetPathValue("id", taskID)
	w = httptest.NewRecorder()
	s.secTaskTimeline(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), taskID) {
		t.Fatalf("timeline status=%d body=%s", w.Code, w.Body)
	}

	w = httptest.NewRecorder()
	s.secVerifyChain(w, httptest.NewRequest(http.MethodGet, "/api/security/events/verify", nil))
	var verification struct {
		Valid   bool `json:"valid"`
		Checked int  `json:"checked"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &verification); err != nil || w.Code != http.StatusOK || !verification.Valid || verification.Checked < 2 {
		t.Fatalf("verify status=%d result=%+v err=%v", w.Code, verification, err)
	}

	w = httptest.NewRecorder()
	s.secExportEvents(w, httptest.NewRequest(http.MethodGet, "/api/security/events/export?task="+taskID+"&type=tool.allowed&format=jsonl", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), "ndjson") || len(strings.Split(strings.TrimSpace(w.Body.String()), "\n")) != 1 {
		t.Fatalf("JSONL export status=%d headers=%v body=%s", w.Code, w.Header(), w.Body)
	}
	w = httptest.NewRecorder()
	s.secExportEvents(w, httptest.NewRequest(http.MethodGet, "/api/security/events/export?task="+taskID+"&type=tool.blocked&format=csv", nil))
	rows, err := csv.NewReader(w.Body).ReadAll()
	if w.Code != http.StatusOK || err != nil || len(rows) != 2 || rows[1][6] != "tool.blocked" {
		t.Fatalf("CSV export status=%d rows=%d err=%v", w.Code, len(rows), err)
	}

	w = httptest.NewRecorder()
	s.secAuditHealth(w, httptest.NewRequest(http.MethodGet, "/api/security/events/health", nil))
	var health struct {
		Enabled bool        `json:"enabled"`
		Stats   audit.Stats `json:"stats"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &health); err != nil || !health.Enabled || health.Stats.Written < 2 {
		t.Fatalf("health=%+v err=%v", health, err)
	}
}

func TestSecurityAuditRBACMappingsPreserveExistingRoutes(t *testing.T) {
	for _, path := range []string{"/api/audit/logs", "/api/security/events", "/api/security/events/export", "/api/security/tasks/7/timeline"} {
		if got := permissionForRequest(http.MethodGet, path); got != "log:read" {
			t.Fatalf("GET %s permission=%q, want log:read", path, got)
		}
	}
	if got := permissionForRequest(http.MethodGet, "/api/security/policy"); got != "config:read" {
		t.Fatalf("existing policy read permission changed: %q", got)
	}
	if got := permissionForRequest(http.MethodPut, "/api/security/policy"); got != "config:write" {
		t.Fatalf("existing policy write permission changed: %q", got)
	}
}
