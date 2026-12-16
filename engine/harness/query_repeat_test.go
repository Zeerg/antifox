package harness

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"testing"

	"antifox/engine/llm"
)

type thinkingThenAnswerProvider struct {
	calls    int
	thinking int
}

func (p *thinkingThenAnswerProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		if p.calls <= p.thinking {
			yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "working"}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *thinkingThenAnswerProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("unexpected non-streaming call")
}

type repeatStopHook struct {
	calls    int
	maxNudge int
}

func (h *repeatStopHook) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (h *repeatStopHook) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (h *repeatStopHook) Stop(context.Context, []llm.Message) (bool, []string, string) {
	h.calls++
	if h.calls > h.maxNudge {
		return false, nil, ""
	}
	return false, []string{fmt.Sprintf("continue-%d", h.calls)}, ""
}
func (h *repeatStopHook) RepeatStop() bool { return true }

func runThinkingNudge(t *testing.T, hooks HookRunner, thinking int) (Terminal, int) {
	t.Helper()
	prov := &thinkingThenAnswerProvider{thinking: thinking}
	var terminal Terminal
	for ev, err := range Query(context.Background(), QueryInput{
		Provider: prov,
		Messages: []llm.Message{llm.UserText("work")},
		Hooks:    hooks,
	}, QueryDeps{}) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Kind == KindResult && ev.Terminal != nil {
			terminal = *ev.Terminal
		}
	}
	return terminal, prov.calls
}

func TestRepeatStopHookCanNudgeConsecutiveThinkingTurns(t *testing.T) {
	hook := &repeatStopHook{maxNudge: 2}
	terminal, calls := runThinkingNudge(t, hook, 2)
	if calls != 3 || hook.calls != 3 {
		t.Fatalf("model calls=%d stop calls=%d, want 3 and 3", calls, hook.calls)
	}
	if terminal.Reason != ReasonCompleted || terminal.Text != "done" {
		t.Fatalf("terminal=%+v, want completed answer", terminal)
	}
	var nudges []string
	for _, message := range terminal.Messages {
		if message.Role == llm.RoleUser && strings.HasPrefix(message.Text(), "continue-") {
			nudges = append(nudges, message.Text())
		}
	}
	if len(nudges) != 2 || nudges[0] != "continue-1" || nudges[1] != "continue-2" {
		t.Fatalf("injected nudges=%v, want two consecutive continuations", nudges)
	}
}

type singleStopHook struct{ calls int }

func (h *singleStopHook) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (h *singleStopHook) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (h *singleStopHook) Stop(context.Context, []llm.Message) (bool, []string, string) {
	h.calls++
	return false, []string{"once"}, ""
}

func TestStopHookWithoutRepeatStopKeepsLoopGuard(t *testing.T) {
	hook := &singleStopHook{}
	terminal, calls := runThinkingNudge(t, hook, 3)
	if calls != 2 || hook.calls != 1 {
		t.Fatalf("model calls=%d stop calls=%d, want existing one-nudge behavior", calls, hook.calls)
	}
	if terminal.Reason != ReasonCompleted {
		t.Fatalf("terminal=%+v", terminal)
	}
}
