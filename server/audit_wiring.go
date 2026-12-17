package server

import (
	"context"

	"antifox/security/audit"
)

func (s *Server) auditFor() *audit.Recorder {
	if s == nil || s.m == nil {
		return nil
	}
	return s.m.audit
}

func (e *Engine) emitTaskStarted(ctx context.Context, t *Task) {
	if e == nil || e.m == nil || e.m.audit == nil || t == nil {
		return
	}
	e.m.audit.Emit(ctx, &audit.Event{
		TaskID: t.ID, Agent: "engine", Type: audit.TypeTaskStarted, Severity: audit.SeverityInfo,
		Attributes: map[string]any{"exploration_id": t.ExpID},
	})
}

func (e *Engine) emitTaskLifecycle(ctx context.Context, taskID string, typ audit.EventType, attrs map[string]any) {
	if e == nil || e.m == nil || e.m.audit == nil || taskID == "" {
		return
	}
	severity := audit.SeverityInfo
	if typ == audit.TypeTaskPaused {
		severity = audit.SeverityLow
	}
	e.m.audit.Emit(ctx, &audit.Event{
		TaskID: taskID, Agent: "engine", Type: typ, Severity: severity, Attributes: attrs,
	})
}

func (e *Engine) auditContext(taskID string) context.Context {
	ctx := context.Background()
	if e != nil {
		if traceID, ok := e.traces.Load(taskID); ok {
			ctx = audit.WithTrace(ctx, traceID.(string))
		}
	}
	return ctx
}

func (m *Manager) emitTaskStopped(taskID, status string) {
	if m == nil || m.audit == nil {
		return
	}
	severity := audit.SeverityInfo
	if status == "failed" || status == "timeout" {
		severity = audit.SeverityMedium
	}
	m.audit.Emit(context.Background(), &audit.Event{
		TaskID: taskID, Agent: "engine", Type: audit.TypeTaskStopped, Severity: severity,
		Attributes: map[string]any{"status": status},
	})
}
