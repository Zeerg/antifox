package audit

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestRedactRemovesSecretsRecursively(t *testing.T) {
	in := map[string]any{
		"authorization": "Bearer abcdefghijkl",
		"command":       "curl -H 'Authorization: Bearer abcdefghijkl' https://example.com",
		"dsn":           "postgresql://user:hunter2@db/prod",
		"note":          "password=hunter2",
		"nested":        []any{map[string]any{"api_key": "nested-secret"}},
		"plain":         "nmap -sV 10.0.0.1",
	}
	out := Redact(in)
	blob := strings.Join([]string{
		out["authorization"].(string), out["command"].(string), out["dsn"].(string), out["note"].(string),
	}, " ")
	for _, secret := range []string{"abcdefghijkl", "hunter2"} {
		if strings.Contains(blob, secret) {
			t.Fatalf("secret %q leaked: %+v", secret, out)
		}
	}
	nested := out["nested"].([]any)[0].(map[string]any)
	if nested["api_key"] != "[redacted]" {
		t.Fatalf("nested secret not redacted: %+v", nested)
	}
	if out["plain"] != in["plain"] {
		t.Fatalf("benign value changed: %q", out["plain"])
	}
	if in["authorization"] != "Bearer abcdefghijkl" {
		t.Fatal("Redact mutated its input")
	}
}

func TestRedactTruncatesWithoutInvalidUTF8(t *testing.T) {
	out := Redact(map[string]any{"result": strings.Repeat("a", maxAttrString) + "€"})
	got := out["result"].(string)
	if !strings.HasSuffix(got, "[truncated]") || !utf8.ValidString(got) {
		t.Fatalf("invalid truncation: %q", got)
	}
}

func TestNormalizeContextAndHash(t *testing.T) {
	trace, span := NewTraceID(), NewSpanID()
	ctx := WithSpan(WithTrace(context.Background(), trace), span)
	ev := &Event{Type: TypeToolRequested, Attributes: map[string]any{"token": "abc"}}
	NormalizeContext(ctx, ev)
	if ev.TraceID != trace || ev.ParentSpanID != span || len(ev.SpanID) != 16 {
		t.Fatalf("correlation defaults: %+v", ev)
	}
	if ev.Attributes["token"] != "[redacted]" {
		t.Fatalf("attributes not redacted: %+v", ev.Attributes)
	}
	if ev.Timestamp.Location() != time.UTC || ev.Timestamp.Nanosecond()%1000 != 0 {
		t.Fatalf("timestamp not normalized for PostgreSQL: %v", ev.Timestamp)
	}

	other := *ev
	other.Attributes = map[string]any{"token": "[redacted]"}
	if HashEvent("", ev) != HashEvent("", &other) {
		t.Fatal("equivalent attributes produced different hashes")
	}
	if HashEvent("previous", ev) == HashEvent("", ev) {
		t.Fatal("previous hash does not affect event hash")
	}
	other.Attributes["token"] = "tampered"
	if HashEvent("", ev) == HashEvent("", &other) {
		t.Fatal("attribute tampering did not change hash")
	}
}

func TestEventVocabulary(t *testing.T) {
	if !TypeModelCall.Valid() || !TypePolicyVerdict.Valid() || !SeverityCritical.Valid() {
		t.Fatal("known event or severity rejected")
	}
	if EventType("made.up").Valid() || Severity("notice").Valid() {
		t.Fatal("unknown event or severity accepted")
	}
}

type memStore struct {
	mu     sync.Mutex
	events []*Event
	delay  time.Duration
	fail   bool
}

func (m *memStore) AppendSecurityEvent(_ context.Context, ev *Event) (int64, error) {
	if m.delay > 0 {
		time.Sleep(m.delay)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return 0, context.DeadlineExceeded
	}
	ev.ID = int64(len(m.events) + 1)
	m.events = append(m.events, ev)
	return ev.ID, nil
}

func (m *memStore) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.events)
}

func TestRecorderCountsDropsAndWritesCriticalEvents(t *testing.T) {
	store := &memStore{delay: 2 * time.Millisecond}
	rec := NewRecorder(store, 2)
	defer rec.Close()
	for i := 0; i < 20; i++ {
		rec.Emit(context.Background(), &Event{Type: TypeToolRequested})
	}
	if err := rec.EmitSync(context.Background(), &Event{Type: TypeToolBlocked, Severity: SeverityCritical}); err != nil {
		t.Fatal(err)
	}
	if err := rec.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	stats := rec.Stats()
	if stats.Dropped == 0 || stats.Written == 0 || store.count() != int(stats.Written) {
		t.Fatalf("unexpected recorder stats: %+v, stored=%d", stats, store.count())
	}
}

func TestRecorderCountsFailuresAndDrainsOnClose(t *testing.T) {
	failed := NewRecorder(&memStore{fail: true}, 4)
	if err := failed.EmitSync(context.Background(), &Event{Type: TypeToolBlocked}); err == nil {
		t.Fatal("expected persistence error")
	}
	if failed.Stats().Failed != 1 {
		t.Fatalf("failure not counted: %+v", failed.Stats())
	}
	failed.Close()

	store := &memStore{}
	rec := NewRecorder(store, 16)
	for i := 0; i < 8; i++ {
		rec.Emit(context.Background(), &Event{Type: TypeToolCompleted})
	}
	rec.Close()
	if store.count() != 8 {
		t.Fatalf("close did not drain queue: stored=%d", store.count())
	}
	rec.Emit(context.Background(), &Event{Type: TypeToolCompleted})
	if rec.Stats().Dropped != 1 {
		t.Fatalf("post-close event not counted as dropped: %+v", rec.Stats())
	}
}
