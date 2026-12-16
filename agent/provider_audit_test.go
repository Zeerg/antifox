package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"antifox/engine/transcript"
	"antifox/llmrec"
	"antifox/security/audit"
)

type modelAuditStore struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *modelAuditStore) AppendSecurityEvent(_ context.Context, ev *audit.Event) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev.ID = int64(len(s.events) + 1)
	s.events = append(s.events, *ev)
	return ev.ID, nil
}

func TestModelCallEventCarriesUsageWithoutPromptContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeOpenAIResponse(w, "ok")
	}))
	defer srv.Close()
	usageStore := &fakeLLMStore{}
	eventStore := &modelAuditStore{}
	recorder := audit.NewRecorder(eventStore, 8)
	defer recorder.Close()
	cfg := ConfigFrom("openai", "test-model", srv.URL, "configured-secret", "")
	cfg.MaxRetries = -1
	cfg.Recorder = llmrec.NewWithStore(usageStore, false, 1024, 100).WithAudit(recorder)
	cfg.ProfileName = "primary"
	provider, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	ctx := llmrec.WithTaskID(transcript.WithSessionID(context.Background(), "exp42-worker-i3"), "7")
	ctx = audit.WithSpan(audit.WithTrace(ctx, audit.NewTraceID()), audit.NewSpanID())
	if _, _, _, err := provider.Complete(ctx, completeTestRequest("private prompt content")); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}

	eventStore.mu.Lock()
	defer eventStore.mu.Unlock()
	if len(eventStore.events) != 1 {
		t.Fatalf("model events=%d", len(eventStore.events))
	}
	ev := eventStore.events[0]
	if ev.Type != audit.TypeModelCall || ev.TaskID != "7" || ev.Agent != "worker" || ev.ParentSpanID == "" {
		t.Fatalf("model event correlation: %+v", ev)
	}
	if ev.Attributes["input_tokens"] != 11 || ev.Attributes["output_tokens"] != 7 || ev.Attributes["profile_name"] != "primary" {
		t.Fatalf("model usage attributes: %+v", ev.Attributes)
	}
	if id, ok := ev.Attributes["llm_usage_id"].(int64); !ok || id != 1 {
		t.Fatalf("model event is not linked to llm_usage: %+v", ev.Attributes)
	}
	for _, value := range ev.Attributes {
		if value == "private prompt content" {
			t.Fatal("prompt content leaked into model event")
		}
	}
}
