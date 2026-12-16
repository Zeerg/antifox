package agent

import (
	"strings"
	"testing"
)

func TestReliabilityPromptDirectives(t *testing.T) {
	tests := []struct {
		name   string
		prompt string
		want   []string
	}{
		{
			name:   "planner anti-stall and state-aware retry",
			prompt: plannerDefaultTmpl,
			want:   []string{"Anti-stall hard floor", "frontier_open=0", "State=exhausted or blocked is NOT completion", "get_worker_output / get_worker_trace", "AT MOST ONE re-check"},
		},
		{
			name:   "worker domain self-check and explicit negatives",
			prompt: workerDefaultTmpl,
			want:   []string{"Problem-domain self-check", "SAME asset", "Tested authorization", "may be treated as untested"},
		},
		{
			name:   "solo problem-domain pass",
			prompt: pentestDefaultTmpl,
			want:   []string{"Problem-domain pass", "tested X; not found", "tested-clean from never-tested"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, want := range tt.want {
				if !strings.Contains(tt.prompt, want) {
					t.Errorf("prompt missing %q", want)
				}
			}
		})
	}
}

func TestWrapupDefaultsTenTurnsAndPreserveOverrides(t *testing.T) {
	for _, key := range []string{"worker", "planner", "mainagent", "custom"} {
		if got := WrapupTurnsDefault(key); got != 10 {
			t.Errorf("WrapupTurnsDefault(%q) = %d, want 10", key, got)
		}
	}
	old := WrapupMaxTurnsOverride
	t.Cleanup(func() { WrapupMaxTurnsOverride = old })
	WrapupMaxTurnsOverride = func(key string) (int, bool) {
		if key == "worker" {
			return 3, true
		}
		return 0, false
	}
	if got := resolveWrapupTurns("worker"); got != 3 {
		t.Fatalf("configured worker wrap-up = %d, want 3", got)
	}
	if got := resolveWrapupTurns("planner"); got != 10 {
		t.Fatalf("default planner wrap-up = %d, want 10", got)
	}
}
