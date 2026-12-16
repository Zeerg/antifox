package db

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ExportSecurityEvents writes at most 5000 matching rows oldest first.
func (d *DB) ExportSecurityEvents(ctx context.Context, w io.Writer, format string, f SecurityEventFilter) (int, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "jsonl"
	}
	if format != "jsonl" && format != "csv" {
		return 0, fmt.Errorf("export security events: format must be jsonl or csv")
	}
	f.Limit = 5000
	events, err := d.ListSecurityEvents(ctx, f)
	if err != nil {
		return 0, err
	}
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	if format == "jsonl" {
		enc := json.NewEncoder(w)
		for _, event := range events {
			if err := enc.Encode(event); err != nil {
				return 0, fmt.Errorf("export security events as JSONL: %w", err)
			}
		}
		return len(events), nil
	}

	cw := csv.NewWriter(w)
	header := []string{"id", "trace_id", "span_id", "parent_span_id", "task_id", "agent", "event_type", "severity", "occurred_at", "attributes", "prev_hash", "integrity_hash"}
	if err := cw.Write(header); err != nil {
		return 0, fmt.Errorf("export security events as CSV header: %w", err)
	}
	for _, event := range events {
		row := []string{
			strconv.FormatInt(event.ID, 10), event.TraceID, event.SpanID, event.ParentSpanID,
			event.TaskID, event.Agent, event.EventType, event.Severity,
			event.OccurredAt.UTC().Format(time.RFC3339Nano), string(event.Attributes),
			event.PrevHash, event.IntegrityHash,
		}
		if err := cw.Write(row); err != nil {
			return 0, fmt.Errorf("export security events as CSV row %d: %w", event.ID, err)
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return 0, fmt.Errorf("export security events as CSV: %w", err)
	}
	return len(events), nil
}
