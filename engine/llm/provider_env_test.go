package llm

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"antifox/security/policy"
)

func TestNewProviderUsesVaultedAPIKeys(t *testing.T) {
	const helperEnv = "ANTIFOX_LLM_VAULT_TEST_HELPER"
	if os.Getenv(helperEnv) == "1" {
		if err := policy.IsolateCredentials(); err != nil {
			t.Fatalf("IsolateCredentials: %v", err)
		}
		tests := []struct {
			format Format
			want   string
			key    func(Provider) string
		}{
			{FormatAnthropic, "vaulted-anthropic-key", func(p Provider) string {
				return p.(*anthropicProvider).cfg.APIKey
			}},
			{FormatOpenAI, "vaulted-openai-key", func(p Provider) string {
				return p.(*openaiProvider).cfg.APIKey
			}},
			{FormatOpenAIResponses, "vaulted-openai-key", func(p Provider) string {
				return p.(*openaiResponsesProvider).cfg.APIKey
			}},
		}
		for _, tt := range tests {
			p, err := NewProvider(Config{Format: tt.format, BaseURL: "https://example.invalid"})
			if err != nil {
				t.Fatalf("NewProvider(%q): %v", tt.format, err)
			}
			if got := tt.key(p); got != tt.want {
				t.Errorf("NewProvider(%q) API key = %q, want vaulted value", tt.format, got)
			}
		}
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNewProviderUsesVaultedAPIKeys$")
	cmd.Env = append(os.Environ(),
		helperEnv+"=1",
		"ANTHROPIC_API_KEY=vaulted-anthropic-key",
		"OPENAI_API_KEY=vaulted-openai-key",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated LLM provider helper failed: %v\n%s", err, out)
	}
}
