package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// HashEvent computes the SHA-256 integrity hash for an event linked to prevHash.
// JSON object keys are sorted by encoding/json, making attribute hashing stable.
// Storage IDs are deliberately excluded; ordering is provided by the chain.
func HashEvent(prevHash string, ev *Event) string {
	payload := struct {
		Prev     string         `json:"prev"`
		TraceID  string         `json:"trace_id"`
		SpanID   string         `json:"span_id"`
		Parent   string         `json:"parent_span_id"`
		TaskID   string         `json:"task_id"`
		Agent    string         `json:"agent"`
		Type     EventType      `json:"event_type"`
		Severity Severity       `json:"severity"`
		TS       string         `json:"timestamp"`
		Attrs    map[string]any `json:"attributes"`
	}{
		Prev: prevHash, TraceID: ev.TraceID, SpanID: ev.SpanID, Parent: ev.ParentSpanID,
		TaskID: ev.TaskID, Agent: ev.Agent, Type: ev.Type, Severity: ev.Severity,
		TS: ev.Timestamp.UTC().Format("2006-01-02T15:04:05.000000Z07:00"), Attrs: ev.Attributes,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		// The store marshals attributes before calling HashEvent, so this marker is
		// unreachable for persisted events and avoids returning an empty hash.
		raw = []byte(`{"error":"marshal"}`)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
