package guard

import (
	"context"
	"strings"
	"sync"
	"testing"

	"antifox/intercept"
	"antifox/security/audit"
)

type guardAuditStore struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *guardAuditStore) AppendSecurityEvent(_ context.Context, ev *audit.Event) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev.ID = int64(len(s.events) + 1)
	s.events = append(s.events, *ev)
	return ev.ID, nil
}

func (s *guardAuditStore) snapshot() []audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.Event(nil), s.events...)
}

func TestGuardEmitsCorrelatedRedactedTimeline(t *testing.T) {
	store := &guardAuditStore{}
	recorder := audit.NewRecorder(store, 32)
	defer recorder.Close()
	g := New().WithAudit(recorder)
	ctx := intercept.WithTaskContext(context.Background(), "task-audit", "worker-1", nil)
	ctx = audit.WithSpan(audit.WithTrace(ctx, audit.NewTraceID()), audit.NewSpanID())
	input := []byte(`{"command":"curl -H 'Authorization: Bearer guard-test-secret' https://example.com"}`)
	blocked, message, _ := g.Hooks().PreToolUse(ctx, "Bash", input)
	if blocked {
		t.Fatal(message)
	}
	g.Hooks().PostToolUse(ctx, "Bash", input, []byte(`"ok"`), false)
	if err := recorder.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}

	events := store.snapshot()
	if len(events) != 4 {
		t.Fatalf("events=%d, want requested/allowed/policy/completed: %+v", len(events), events)
	}
	wantTypes := []audit.EventType{audit.TypeToolRequested, audit.TypeToolAllowed, audit.TypePolicyVerdict, audit.TypeToolCompleted}
	for i, ev := range events {
		if ev.Type != wantTypes[i] || ev.TaskID != "task-audit" || ev.Agent != "worker-1" {
			t.Fatalf("event %d = %+v", i, ev)
		}
		if ev.TraceID != events[0].TraceID || ev.ParentSpanID != events[0].ParentSpanID || ev.ParentSpanID == "" {
			t.Fatalf("event %d lost trace/span correlation: %+v", i, ev)
		}
	}
	if strings.Contains(events[0].Attributes["command"].(string), "guard-test-secret") {
		t.Fatalf("command secret leaked: %+v", events[0].Attributes)
	}
	if events[3].Attributes["result_digest"] == "" {
		t.Fatal("tool completion did not include a result digest")
	}
}
