package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"antifox/engine/llm"
	"antifox/security/policy"
)

// TestConnectionSendsSessionHeader: when a session header is configured, the
// connection test must send it too (non-empty value) — otherwise gateways like
// opencode return 400 for the missing session id and the test diverges from real runs.
func TestConnectionSendsSessionHeader(t *testing.T) {
	const hk = "X-Session-Id"
	var got string
	var maxTokens int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get(hk)
		var req struct {
			MaxTokens int `json:"max_tokens"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode connection-test request: %v", err)
		}
		maxTokens = req.MaxTokens
		if got == "" {
			http.Error(w, `{"error":{"message":"missing session id"}}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: " + `{"id":"x","object":"chat.completion","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}` + "\n\n"))
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", "m", srv.URL, "k", "")
	cfg.SessionHeaderKey = hk
	if _, err := TestConnection(context.Background(), cfg); err != nil {
		t.Fatalf("TestConnection with session header: %v", err)
	}
	if got == "" {
		t.Fatalf("expected %s header to be sent", hk)
	}
	if maxTokens != 8192 {
		t.Fatalf("max_tokens = %d, want 8192 so reasoning models can emit a visible reply", maxTokens)
	}
}

// TestConnectionRejectsThinkingOnlyReply: reasoning without visible text is not a passing connection.
func TestConnectionRejectsThinkingOnlyReply(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: " + `{"id":"x","object":"chat.completion","model":"m","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"considering the request"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}` + "\n\n"))
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", "m", srv.URL, "k", "")
	if _, err := TestConnection(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "no visible reply") {
		t.Fatalf("TestConnection thinking-only error = %v, want no-visible-reply failure", err)
	}
}

// TestConnectionNoSessionHeaderWhenUnset: no session header is sent when unset.
func TestConnectionNoSessionHeaderWhenUnset(t *testing.T) {
	const hk = "X-Session-Id"
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get(hk)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: " + `{"id":"x","object":"chat.completion","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}` + "\n\n"))
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", "m", srv.URL, "k", "")
	if _, err := TestConnection(context.Background(), cfg); err != nil {
		t.Fatalf("TestConnection: %v", err)
	}
	if got != "" {
		t.Fatalf("expected no %s header when unset, got %q", hk, got)
	}
}

func TestFromEnvAfterCredentialIsolation(t *testing.T) {
	const helperEnv = "ANTIFOX_PROVIDER_VAULT_TEST_HELPER"
	if os.Getenv(helperEnv) == "1" {
		if err := policy.IsolateCredentials(); err != nil {
			t.Fatalf("IsolateCredentials: %v", err)
		}
		cfg, ok := FromEnv()
		if !ok {
			t.Fatal("FromEnv did not resolve the vaulted API key")
		}
		if cfg.Format != llm.FormatAnthropic || cfg.APIKey != "vaulted-anthropic-key" {
			t.Fatalf("FromEnv returned format %q and key %q", cfg.Format, cfg.APIKey)
		}
		if _, ok := os.LookupEnv("ANTHROPIC_API_KEY"); ok {
			t.Fatal("API key remains in the process environment")
		}
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFromEnvAfterCredentialIsolation$")
	cmd.Env = append(os.Environ(),
		helperEnv+"=1",
		// TestMain takes the suite advisory lock before the helper runs. This
		// helper needs no DB, so avoid inheriting the parent's locked DSN.
		"ANTIFOX_PG_DSN=",
		"ANTIFOX_LLM_PROVIDER=",
		"ANTIFOX_LLM_MODEL=",
		"ANTHROPIC_API_KEY=vaulted-anthropic-key",
		"OPENAI_API_KEY=",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated provider helper failed: %v\n%s", err, out)
	}
}
