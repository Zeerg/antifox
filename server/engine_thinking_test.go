package server

import (
	"context"
	"sync/atomic"
	"testing"

	"antifox/engine/llm"
)

type stopHookStub struct {
	prevent  bool
	blocking []string
	message  string
}

func (s stopHookStub) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (s stopHookStub) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (s stopHookStub) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return s.prevent, s.blocking, s.message
}

func thinkingOnlyMessages() []llm.Message {
	return []llm.Message{
		llm.UserText("test the intent"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockThinking, Thinking: "choose the next probe"}}},
	}
}

func TestSteerHooksThinkingOnlyNudgeAndLimit(t *testing.T) {
	h := steerHooks{nudges: &atomic.Int64{}, repeat: &atomic.Bool{}, limit: 2, label: "test #1"}
	for i := 1; i <= 2; i++ {
		prevent, blocking, msg := h.Stop(context.Background(), thinkingOnlyMessages())
		if prevent || msg != "" || len(blocking) != 1 || blocking[0] != emptyTurnNudge {
			t.Fatalf("nudge %d = (%v, %v, %q), want one continuation", i, prevent, blocking, msg)
		}
		if !h.RepeatStop() {
			t.Fatalf("nudge %d must allow the next consecutive stop-hook decision", i)
		}
	}
	prevent, blocking, msg := h.Stop(context.Background(), thinkingOnlyMessages())
	if prevent || len(blocking) != 0 || msg != "" {
		t.Fatalf("after limit = (%v, %v, %q), want normal stop", prevent, blocking, msg)
	}
	if h.RepeatStop() {
		t.Fatal("exhausted nudge budget must not bypass the loop's repeat guard")
	}
}

func TestSteerHooksThinkingOnlyDetection(t *testing.T) {
	h := steerHooks{nudges: &atomic.Int64{}, limit: 2}
	tests := []struct {
		name     string
		messages []llm.Message
	}{
		{name: "no assistant", messages: []llm.Message{llm.UserText("start")}},
		{name: "visible text", messages: []llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}}},
		{name: "tool call", messages: []llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, Name: "Bash"}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if isThinkingOnlyTurn(tt.messages) {
				t.Fatal("isThinkingOnlyTurn returned true")
			}
			_, blocking, _ := h.Stop(context.Background(), tt.messages)
			if len(blocking) != 0 {
				t.Fatalf("unexpected nudge: %v", blocking)
			}
		})
	}
}

func TestSteerHooksThinkingOnlyRespectsInnerStop(t *testing.T) {
	tests := []struct {
		name  string
		inner stopHookStub
	}{
		{name: "prevent", inner: stopHookStub{prevent: true, message: "guard stop"}},
		{name: "blocking", inner: stopHookStub{blocking: []string{"guard continuation"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := steerHooks{inner: tt.inner, nudges: &atomic.Int64{}, limit: 2}
			prevent, blocking, msg := h.Stop(context.Background(), thinkingOnlyMessages())
			if prevent != tt.inner.prevent || msg != tt.inner.message {
				t.Fatalf("inner result changed: prevent=%v message=%q", prevent, msg)
			}
			if len(blocking) != len(tt.inner.blocking) || h.nudges.Load() != 0 {
				t.Fatalf("nudge overrode inner hook: blocking=%v nudges=%d", blocking, h.nudges.Load())
			}
		})
	}
}
