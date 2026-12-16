package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"antifox/db"
	"antifox/engine/llm"
	"antifox/engine/transcript"
	"antifox/llmpool"
	"antifox/llmrec"
)

type fakeLLMStore struct {
	mu           sync.Mutex
	usage        []db.LLMUsage
	records      []db.LLMRecord
	retentionSet []int
}

func (f *fakeLLMStore) InsertLLMUsage(u *db.LLMUsage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u.ID = int64(len(f.usage) + 1)
	f.usage = append(f.usage, *u)
	return nil
}

func (f *fakeLLMStore) InsertLLMRecord(r *db.LLMRecord, maxRows int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records = append(f.records, *r)
	f.retentionSet = append(f.retentionSet, maxRows)
	return nil
}

func (f *fakeLLMStore) snapshot() ([]db.LLMUsage, []db.LLMRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	usage := append([]db.LLMUsage(nil), f.usage...)
	records := append([]db.LLMRecord(nil), f.records...)
	return usage, records
}

func writeOpenAIResponse(w http.ResponseWriter, text string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"id":"call-1","object":"chat.completion","model":"test-model","choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":7,"prompt_tokens_details":{"cached_tokens":3}}}`, text)
}

func completeTestRequest(text string) llm.CompletionRequest {
	return llm.CompletionRequest{Messages: []llm.Message{llm.UserText(text)}, MaxTokens: 32}
}

func observedProvider(t *testing.T, serverURL string, store *fakeLLMStore, capture bool, bodyLimit int) llm.Provider {
	t.Helper()
	cfg := ConfigFrom("openai", "test-model", serverURL, "configured-secret", "")
	cfg.MaxRetries = -1
	cfg.Recorder = llmrec.NewWithStore(store, capture, bodyLimit, 100)
	cfg.ProfileName = "primary"
	provider, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	return provider
}

func TestLLMRecordingSuccessAndRedaction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeOpenAIResponse(w, "reply configured-secret")
	}))
	defer srv.Close()
	store := &fakeLLMStore{}
	provider := observedProvider(t, srv.URL, store, true, 64*1024)
	ctx := llmrec.WithTaskID(transcript.WithSessionID(context.Background(), "exp42-worker-i3"), "7")
	req := completeTestRequest("prompt configured-secret")
	req.Tools = []llm.ToolSchema{{
		Name: "Bash", Description: "run a command",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"wire_only_property": map[string]any{"type": "string"}}},
	}}
	msg, _, _, err := provider.Complete(ctx, req)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if msg.Text() != "reply configured-secret" {
		t.Fatalf("caller response changed: %q", msg.Text())
	}
	usage, records := store.snapshot()
	if len(usage) != 1 || len(records) != 1 {
		t.Fatalf("rows = %d usage, %d records; want one each", len(usage), len(records))
	}
	u := usage[0]
	if u.Status != "ok" || u.Attempts != 1 || u.TaskID != "7" || u.ExplorationID != 42 || u.Worker != "worker" {
		t.Fatalf("usage metadata = %+v", u)
	}
	if u.InputTokens != 11 || u.OutputTokens != 7 || u.CacheRead != 3 || u.ProfileName != "primary" {
		t.Fatalf("usage tokens/profile = %+v", u)
	}
	rec := records[0]
	if !strings.Contains(rec.RawRequest, "test-model") || !strings.Contains(rec.RawResponse, "reply") {
		t.Fatalf("missing raw success bodies: request=%q response=%q", rec.RawRequest, rec.RawResponse)
	}
	if !strings.Contains(rec.RawRequest, "wire_only_property") || strings.Contains(rec.RequestBody, "wire_only_property") {
		t.Fatalf("raw tool schema was not preserved: raw=%q normalized=%q", rec.RawRequest, rec.RequestBody)
	}
	if strings.Contains(rec.RawRequest, "configured-secret") || strings.Contains(rec.RawResponse, "configured-secret") || strings.Contains(rec.ResponseBody, "configured-secret") {
		t.Fatalf("configured secret leaked: %+v", rec)
	}
	if !strings.Contains(rec.RawRequest, "[REDACTED]") || !strings.Contains(rec.RawResponse, "[REDACTED]") {
		t.Fatalf("redaction marker missing: %+v", rec)
	}
}

func TestLLMRecordingStream(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"streamed\"},\"finish_reason\":null}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":2}}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer srv.Close()
	store := &fakeLLMStore{}
	provider := observedProvider(t, srv.URL, store, true, 64*1024)
	var text string
	for event, err := range provider.Stream(context.Background(), completeTestRequest("stream")) {
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if event.Type == llm.SETextDelta {
			text += event.Text
		}
	}
	if text != "streamed" {
		t.Fatalf("stream text = %q", text)
	}
	usage, records := store.snapshot()
	if len(usage) != 1 || usage[0].InputTokens != 5 || usage[0].OutputTokens != 2 || usage[0].Status != "ok" {
		t.Fatalf("stream usage = %+v", usage)
	}
	if len(records) != 1 || !strings.Contains(records[0].ResponseBody, "streamed") || !strings.Contains(records[0].RawResponse, "data:") {
		t.Fatalf("stream records = %+v", records)
	}
}

func TestLLMRecordingFailedCall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"bad request configured-secret"}}`))
	}))
	defer srv.Close()
	store := &fakeLLMStore{}
	provider := observedProvider(t, srv.URL, store, true, 64*1024)
	_, _, _, err := provider.Complete(context.Background(), completeTestRequest("failure"))
	if err == nil || !strings.Contains(err.Error(), "status 400") {
		t.Fatalf("error = %v, want HTTP 400", err)
	}
	usage, records := store.snapshot()
	if len(usage) != 1 || usage[0].Status != "error" || usage[0].Attempts != 1 {
		t.Fatalf("failed usage = %+v", usage)
	}
	if len(records) != 1 || records[0].Status != "error" || !strings.Contains(records[0].RawResponse, "bad request") {
		t.Fatalf("failed record = %+v", records)
	}
	if strings.Contains(records[0].RawResponse, "configured-secret") || strings.Contains(records[0].Error, "configured-secret") {
		t.Fatalf("failed response secret leaked: %+v", records[0])
	}
}

func TestLLMRecordingTransportFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	serverURL := srv.URL
	srv.Close()
	store := &fakeLLMStore{}
	provider := observedProvider(t, serverURL, store, true, 64*1024)
	_, _, _, err := provider.Complete(context.Background(), completeTestRequest("network failure"))
	if err == nil {
		t.Fatal("expected transport error")
	}
	usage, records := store.snapshot()
	if len(usage) != 1 || usage[0].Status != "error" || usage[0].Attempts != 1 {
		t.Fatalf("transport-failure usage = %+v", usage)
	}
	if len(records) != 1 || records[0].RawRequest == "" || records[0].RawResponse == "" || !strings.Contains(records[0].HTTPAttempts, "error") {
		t.Fatalf("transport-failure record = %+v", records)
	}
}

func TestLLMRecordingRetries(t *testing.T) {
	for _, test := range []struct {
		name       string
		finalCode  int
		wantStatus string
	}{
		{name: "recovers", finalCode: http.StatusOK, wantStatus: "ok"},
		{name: "all attempts fail", finalCode: http.StatusServiceUnavailable, wantStatus: "error"},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.Header().Set("Retry-After", "0")
				if calls == 1 {
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = w.Write([]byte(`{"error":{"message":"ordinary rate limit"}}`))
					return
				}
				if test.finalCode != http.StatusOK {
					w.WriteHeader(test.finalCode)
					_, _ = w.Write([]byte(`{"error":{"message":"gateway unavailable"}}`))
					return
				}
				writeOpenAIResponse(w, "recovered")
			}))
			defer srv.Close()
			store := &fakeLLMStore{}
			cfg := ConfigFrom("openai", "test-model", srv.URL, "configured-secret", "")
			cfg.MaxRetries = 1
			cfg.Recorder = llmrec.NewWithStore(store, true, 64*1024, 100)
			cfg.ProfileName = "primary"
			provider, err := cfg.NewProvider()
			if err != nil {
				t.Fatal(err)
			}
			_, _, _, callErr := provider.Complete(context.Background(), completeTestRequest("retry"))
			if test.wantStatus == "ok" && callErr != nil {
				t.Fatalf("Complete: %v", callErr)
			}
			if test.wantStatus == "error" && callErr == nil {
				t.Fatal("expected terminal error")
			}
			if calls != 2 {
				t.Fatalf("HTTP calls = %d, want 2", calls)
			}
			usage, records := store.snapshot()
			if len(usage) != 1 || usage[0].Attempts != 2 || usage[0].Status != test.wantStatus {
				t.Fatalf("retry usage = %+v", usage)
			}
			if len(records) != 1 || !strings.Contains(records[0].RawResponse, "attempt 1/2") || !strings.Contains(records[0].RawResponse, "attempt 2/2") {
				t.Fatalf("retry wire record = %+v", records)
			}
			if !strings.Contains(records[0].RawResponse, "ordinary rate limit") {
				t.Fatalf("discarded retry body missing: %q", records[0].RawResponse)
			}
		})
	}
}

func TestLLMMeteringWithRawCaptureDisabled(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Retry-After", "0")
		if calls == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		writeOpenAIResponse(w, "ok")
	}))
	defer srv.Close()
	store := &fakeLLMStore{}
	cfg := ConfigFrom("openai", "test-model", srv.URL, "configured-secret", "")
	cfg.MaxRetries = 1
	cfg.Recorder = llmrec.NewWithStore(store, false, 64*1024, 100)
	provider, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := provider.Complete(context.Background(), completeTestRequest("meter only")); err != nil {
		t.Fatal(err)
	}
	usage, records := store.snapshot()
	if len(usage) != 1 || usage[0].Attempts != 2 || usage[0].Status != "ok" {
		t.Fatalf("meter-only usage = %+v", usage)
	}
	if len(records) != 0 {
		t.Fatalf("raw capture disabled but wrote %+v", records)
	}
}

func TestLLMRecordingBounds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(strings.Repeat("x", 4096)))
	}))
	defer srv.Close()
	store := &fakeLLMStore{}
	provider := observedProvider(t, srv.URL, store, true, 64)
	_, _, _, _ = provider.Complete(context.Background(), completeTestRequest(strings.Repeat("y", 4096)))
	_, records := store.snapshot()
	if len(records) != 1 {
		t.Fatalf("records = %d", len(records))
	}
	rec := records[0]
	if !rec.Truncated || len(rec.RawRequest) > 64 || len(rec.RawResponse) > 64+256 || len(rec.RequestBody) > 64 || len(rec.ResponseBody) > 64 {
		t.Fatalf("bounds not enforced: truncated=%v lengths raw=%d/%d normalized=%d/%d", rec.Truncated, len(rec.RawRequest), len(rec.RawResponse), len(rec.RequestBody), len(rec.ResponseBody))
	}
}

func TestQuota429FailsOverImmediately(t *testing.T) {
	primaryCalls, backupCalls := 0, 0
	primaryServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls++
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"insufficient balance"}}`))
	}))
	defer primaryServer.Close()
	backupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupCalls++
		writeOpenAIResponse(w, "backup")
	}))
	defer backupServer.Close()

	store := &fakeLLMStore{}
	newProvider := func(url, profile string) llm.Provider {
		cfg := ConfigFrom("openai", "test-model", url, "configured-secret", "")
		cfg.MaxRetries = 3
		cfg.Recorder = llmrec.NewWithStore(store, true, 64*1024, 100)
		cfg.ProfileName = profile
		provider, err := cfg.NewProvider()
		if err != nil {
			t.Fatal(err)
		}
		return provider
	}
	pool := llmpool.New([]*llmpool.Member{
		{ID: 1, Name: "primary", Model: "test-model", Rank: 2, Prov: newProvider(primaryServer.URL, "primary")},
		{ID: 2, Name: "backup", Model: "test-model", Rank: 1, Prov: newProvider(backupServer.URL, "backup")},
	}, nil)
	_, _, _, err := pool.Complete(context.Background(), completeTestRequest("fail over"))
	if err != nil {
		t.Fatalf("pool Complete: %v", err)
	}
	if primaryCalls != 1 || backupCalls != 1 {
		t.Fatalf("calls primary/backup = %d/%d, want 1/1", primaryCalls, backupCalls)
	}
	usage, records := store.snapshot()
	if len(usage) != 2 || usage[0].Status != "error" || usage[0].ProfileName != "primary" || usage[1].Status != "ok" || usage[1].ProfileName != "backup" {
		t.Fatalf("failover usage = %+v", usage)
	}
	if len(records) != 2 || !strings.Contains(records[0].RawResponse, "insufficient balance") || !strings.Contains(records[0].HTTPAttempts, "429") {
		t.Fatalf("quota wire records = %+v", records)
	}
}

func TestRegular429UsesConfiguredRetries(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"rate limit exceeded","type":"rate_limit"}}`))
	}))
	defer srv.Close()
	store := &fakeLLMStore{}
	cfg := ConfigFrom("openai", "test-model", srv.URL, "configured-secret", "")
	cfg.MaxRetries = 2
	cfg.Recorder = llmrec.NewWithStore(store, true, 64*1024, 100)
	provider, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = provider.Complete(context.Background(), completeTestRequest("rate limit"))
	if err == nil || !strings.Contains(err.Error(), "status 429") {
		t.Fatalf("regular 429 error = %v", err)
	}
	if calls != 3 {
		t.Fatalf("HTTP calls = %d, want initial + 2 retries", calls)
	}
	usage, records := store.snapshot()
	if len(usage) != 1 || usage[0].Attempts != 3 || usage[0].Status != "error" {
		t.Fatalf("regular 429 usage = %+v", usage)
	}
	if len(records) != 1 || !strings.Contains(records[0].RawResponse, "attempt 3/3") {
		t.Fatalf("regular 429 raw record = %+v", records)
	}
}

func TestIsQuotaExhaustedMessage(t *testing.T) {
	for _, test := range []struct {
		message string
		want    bool
	}{
		{"insufficient balance", true},
		{"insufficient_quota", true},
		{"exceeded your current quota", true},
		{"RESOURCE_EXHAUSTED", true},
		{"rate limit exceeded", false},
		{"quota exceeded for quota_metric generate_requests_per_minute", false},
		{"insufficient balance; status 500", false},
		{"too many requests", false},
	} {
		if got := IsQuotaExhaustedMessage(test.message); got != test.want {
			t.Errorf("IsQuotaExhaustedMessage(%q) = %v, want %v", test.message, got, test.want)
		}
	}
}
