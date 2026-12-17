package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"antifox/security/audit"
)

// auditChainLockKey serializes appends across goroutines and processes. The
// unique prev_hash index is a second line of defense against chain forks.
const auditChainLockKey int64 = 7337741003

// AppendSecurityEvent normalizes, redacts, and appends one event to the chain.
func (d *DB) AppendSecurityEvent(ctx context.Context, ev *audit.Event) (int64, error) {
	if ev == nil {
		return 0, fmt.Errorf("append security event: nil event")
	}
	audit.NormalizeContext(ctx, ev)
	if !ev.Type.Valid() {
		return 0, fmt.Errorf("append security event: unknown event type %q", ev.Type)
	}
	if !ev.Severity.Valid() {
		return 0, fmt.Errorf("append security event: unknown severity %q", ev.Severity)
	}
	rawAttrs, err := json.Marshal(ev.Attributes)
	if err != nil {
		return 0, fmt.Errorf("append security event: marshal attributes: %w", err)
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("append security event: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, auditChainLockKey); err != nil {
		return 0, fmt.Errorf("append security event: chain lock: %w", err)
	}

	var prev string
	err = tx.QueryRowContext(ctx, `SELECT integrity_hash FROM security_events ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if err == sql.ErrNoRows {
		prev = ""
	} else if err != nil {
		return 0, fmt.Errorf("append security event: read chain head: %w", err)
	}
	ev.PrevHash = prev
	ev.IntegrityHash = audit.HashEvent(prev, ev)

	var id int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO security_events(
    trace_id, span_id, parent_span_id, task_id, agent, event_type, severity,
    occurred_at, attributes, prev_hash, integrity_hash)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
RETURNING id`, ev.TraceID, ev.SpanID, ev.ParentSpanID, ev.TaskID, ev.Agent,
		string(ev.Type), string(ev.Severity), ev.Timestamp, rawAttrs, prev, ev.IntegrityHash).Scan(&id); err != nil {
		return 0, fmt.Errorf("append security event: insert: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("append security event: commit: %w", err)
	}
	ev.ID = id
	return id, nil
}

// SecurityEvent is one stored timeline row.
type SecurityEvent struct {
	ID            int64           `json:"id"`
	TraceID       string          `json:"trace_id"`
	SpanID        string          `json:"span_id"`
	ParentSpanID  string          `json:"parent_span_id"`
	TaskID        string          `json:"task_id"`
	Agent         string          `json:"agent"`
	EventType     string          `json:"event_type"`
	Severity      string          `json:"severity"`
	OccurredAt    time.Time       `json:"occurred_at"`
	Attributes    json.RawMessage `json:"attributes"`
	PrevHash      string          `json:"prev_hash"`
	IntegrityHash string          `json:"integrity_hash"`
}

const securityEventCols = `id, trace_id, span_id, parent_span_id, task_id, agent,
       event_type, severity, occurred_at, attributes, prev_hash, integrity_hash`

func scanSecurityEvent(row interface{ Scan(...any) error }) (SecurityEvent, error) {
	var e SecurityEvent
	var attrs []byte
	err := row.Scan(&e.ID, &e.TraceID, &e.SpanID, &e.ParentSpanID, &e.TaskID, &e.Agent,
		&e.EventType, &e.Severity, &e.OccurredAt, &attrs, &e.PrevHash, &e.IntegrityHash)
	e.Attributes = json.RawMessage(attrs)
	return e, err
}

// SecurityEventFilter narrows timeline queries.
type SecurityEventFilter struct {
	TaskID      string
	TraceID     string
	EventType   string
	MinSeverity string
	Limit       int
	BeforeID    int64
}

var severityOrder = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// ListSecurityEvents returns matching rows newest first.
func (d *DB) ListSecurityEvents(ctx context.Context, f SecurityEventFilter) ([]*SecurityEvent, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 5000 {
		limit = 5000
	}
	query := `SELECT ` + securityEventCols + ` FROM security_events WHERE 1=1`
	args := []any{}
	add := func(clause string, v any) {
		args = append(args, v)
		query += fmt.Sprintf(clause, len(args))
	}
	if v := strings.TrimSpace(f.TaskID); v != "" {
		add(" AND task_id=$%d", v)
	}
	if v := strings.TrimSpace(f.TraceID); v != "" {
		add(" AND trace_id=$%d", v)
	}
	if v := strings.TrimSpace(f.EventType); v != "" {
		add(" AND event_type=$%d", v)
	}
	if level, ok := severityOrder[strings.ToLower(strings.TrimSpace(f.MinSeverity))]; ok {
		levels := make([]string, 0, len(severityOrder))
		for _, name := range []string{"info", "low", "medium", "high", "critical"} {
			if severityOrder[name] >= level {
				levels = append(levels, name)
			}
		}
		add(" AND severity=ANY($%d)", levels)
	}
	if f.BeforeID > 0 {
		add(" AND id<$%d", f.BeforeID)
	}
	args = append(args, limit)
	query += fmt.Sprintf(` ORDER BY id DESC LIMIT $%d`, len(args))

	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list security events: %w", err)
	}
	defer rows.Close()
	out := []*SecurityEvent{}
	for rows.Next() {
		e, err := scanSecurityEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("list security events: scan: %w", err)
		}
		out = append(out, &e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list security events: rows: %w", err)
	}
	return out, nil
}

// TaskTimeline returns the most recent task events oldest first.
func (d *DB) TaskTimeline(ctx context.Context, taskID string, limit int) ([]*SecurityEvent, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 2000 {
		limit = 2000
	}
	rows, err := d.QueryContext(ctx, `
SELECT * FROM (
    SELECT `+securityEventCols+` FROM security_events
    WHERE task_id=$1 ORDER BY id DESC LIMIT $2
) recent ORDER BY id ASC`, taskID, limit)
	if err != nil {
		return nil, fmt.Errorf("task security timeline: %w", err)
	}
	defer rows.Close()
	out := []*SecurityEvent{}
	for rows.Next() {
		e, err := scanSecurityEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("task security timeline: scan: %w", err)
		}
		out = append(out, &e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("task security timeline: rows: %w", err)
	}
	return out, nil
}

// ChainVerification identifies the first invalid row, if any.
type ChainVerification struct {
	Checked  int    `json:"checked"`
	Valid    bool   `json:"valid"`
	BrokenAt int64  `json:"broken_at,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// VerifySecurityChain walks the complete persisted chain in insertion order.
func (d *DB) VerifySecurityChain(ctx context.Context) (ChainVerification, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+securityEventCols+` FROM security_events ORDER BY id ASC`)
	if err != nil {
		return ChainVerification{}, fmt.Errorf("verify security chain: query: %w", err)
	}
	defer rows.Close()

	res := ChainVerification{Valid: true}
	prev := ""
	for rows.Next() {
		e, err := scanSecurityEvent(rows)
		if err != nil {
			return res, fmt.Errorf("verify security chain: scan: %w", err)
		}
		res.Checked++
		if e.PrevHash != prev {
			res.Valid, res.BrokenAt = false, e.ID
			res.Reason = "prev_hash does not match the previous row"
			return res, nil
		}
		ev := &audit.Event{
			TraceID: e.TraceID, SpanID: e.SpanID, ParentSpanID: e.ParentSpanID,
			TaskID: e.TaskID, Agent: e.Agent, Type: audit.EventType(e.EventType),
			Severity: audit.Severity(e.Severity), Timestamp: e.OccurredAt,
			Attributes: map[string]any{},
		}
		if err := json.Unmarshal(e.Attributes, &ev.Attributes); err != nil {
			return res, fmt.Errorf("verify security chain: decode attributes at row %d: %w", e.ID, err)
		}
		if want := audit.HashEvent(prev, ev); want != e.IntegrityHash {
			res.Valid, res.BrokenAt = false, e.ID
			res.Reason = "integrity_hash does not match the row content"
			return res, nil
		}
		prev = e.IntegrityHash
	}
	if err := rows.Err(); err != nil {
		return res, fmt.Errorf("verify security chain: rows: %w", err)
	}
	return res, nil
}
