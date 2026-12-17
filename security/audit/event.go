// Package audit defines append-only behavior events, correlation IDs, redaction,
// and the asynchronous recorder used by the security timeline.
package audit

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Severity is the review priority attached to an event.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Valid reports whether s is supported by the timeline schema.
func (s Severity) Valid() bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	default:
		return false
	}
}

// EventType is the closed vocabulary of behavior events.
type EventType string

const (
	TypeTaskStarted   EventType = "task.started"
	TypeTaskPaused    EventType = "task.paused"
	TypeTaskResumed   EventType = "task.resumed"
	TypeTaskStopped   EventType = "task.stopped"
	TypeToolRequested EventType = "tool.requested"
	TypeToolAllowed   EventType = "tool.allowed"
	TypeToolBlocked   EventType = "tool.blocked"
	TypeToolCompleted EventType = "tool.completed"
	TypeToolUntrusted EventType = "tool.untrusted"
	TypePolicyVerdict EventType = "policy.decision"
	TypeModelCall     EventType = "model.call"
)

// Valid reports whether t is part of the timeline vocabulary.
func (t EventType) Valid() bool {
	switch t {
	case TypeTaskStarted, TypeTaskPaused, TypeTaskResumed, TypeTaskStopped,
		TypeToolRequested, TypeToolAllowed, TypeToolBlocked, TypeToolCompleted,
		TypeToolUntrusted, TypePolicyVerdict, TypeModelCall:
		return true
	default:
		return false
	}
}

// Event is one append-only timeline record. TraceID and SpanID use the
// OpenTelemetry 32/16 hexadecimal character convention when generated here.
type Event struct {
	TraceID      string         `json:"trace_id"`
	SpanID       string         `json:"span_id"`
	ParentSpanID string         `json:"parent_span_id,omitempty"`
	TaskID       string         `json:"task_id,omitempty"`
	Agent        string         `json:"agent,omitempty"`
	Type         EventType      `json:"event_type"`
	Severity     Severity       `json:"severity"`
	Timestamp    time.Time      `json:"timestamp"`
	Attributes   map[string]any `json:"attributes,omitempty"`

	// The store fills these fields when the event is appended.
	ID            int64  `json:"id,omitempty"`
	PrevHash      string `json:"prev_hash,omitempty"`
	IntegrityHash string `json:"integrity_hash,omitempty"`
}

type traceKey struct{}
type spanKey struct{}

// WithTrace returns a context carrying traceID.
func WithTrace(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, traceKey{}, traceID)
}

// TraceFrom returns the trace ID attached to ctx, or an empty string.
func TraceFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(traceKey{}).(string)
	return v
}

// WithSpan returns a context carrying the current operation span ID.
func WithSpan(ctx context.Context, spanID string) context.Context {
	return context.WithValue(ctx, spanKey{}, spanID)
}

// SpanFrom returns the current operation span ID, or an empty string.
func SpanFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(spanKey{}).(string)
	return v
}

// NewTraceID returns a random 32-character hexadecimal trace ID.
func NewTraceID() string { return randomHex(16) }

// NewSpanID returns a random 16-character hexadecimal span ID.
func NewSpanID() string { return randomHex(8) }

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// Correlation IDs are diagnostic, not authorization tokens. Preserve the
		// expected shape even if the operating system random source fails.
		fallback := []byte(time.Now().UTC().Format(time.RFC3339Nano))
		sum := sha256.Sum256(fallback)
		return hex.EncodeToString(sum[:])[:n*2]
	}
	return hex.EncodeToString(b)
}

// NormalizeContext applies correlation IDs from ctx and then fills defaults.
func NormalizeContext(ctx context.Context, ev *Event) {
	if ev == nil {
		return
	}
	if ev.TraceID == "" {
		ev.TraceID = TraceFrom(ctx)
	}
	if ev.ParentSpanID == "" {
		ev.ParentSpanID = SpanFrom(ctx)
	}
	Normalize(ev)
}

// Normalize fills defaults and redacts attributes. PostgreSQL stores timestamps
// at microsecond precision, so truncation here keeps hashes stable after reads.
func Normalize(ev *Event) {
	if ev == nil {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	} else {
		ev.Timestamp = ev.Timestamp.UTC()
	}
	ev.Timestamp = ev.Timestamp.Truncate(time.Microsecond)
	if ev.TraceID == "" {
		ev.TraceID = NewTraceID()
	}
	if ev.SpanID == "" {
		ev.SpanID = NewSpanID()
	}
	if ev.Severity == "" {
		ev.Severity = SeverityInfo
	}
	ev.Attributes = Redact(ev.Attributes)
}

// Store is the append-only persistence boundary implemented by db.DB.
type Store interface {
	AppendSecurityEvent(ctx context.Context, ev *Event) (int64, error)
}
