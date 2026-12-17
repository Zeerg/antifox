package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"antifox/engine/harness"
	"antifox/engine/llm"
)

func TestReasonHintCoversEveryTerminalReason(t *testing.T) {
	all := []harness.TerminalReason{
		harness.ReasonCompleted, harness.ReasonBlockingLimit, harness.ReasonImageError,
		harness.ReasonModelError, harness.ReasonAbortedStreaming, harness.ReasonAbortedTools,
		harness.ReasonPromptTooLong, harness.ReasonStopHookPrevented, harness.ReasonHookStopped,
		harness.ReasonMaxTurns, harness.ReasonTimeout,
	}
	for _, reason := range all {
		if strings.TrimSpace(reasonHint[reason]) == "" {
			t.Errorf("terminal reason %q has no explanation", reason)
		}
	}
}

func TestAbortCausePropagatesThroughRunContextChain(t *testing.T) {
	execCtx, cancelExec := context.WithCancelCause(context.Background())
	workCtx, cancelWork := context.WithCancelCause(execCtx)
	defer cancelWork(nil)
	runCtx, cancelRun := context.WithTimeoutCause(workCtx, time.Hour, AbortRunHardTimeout)
	defer cancelRun()
	cancelExec(AbortPausedByUser)
	code, _, text, ok := AbortReason(runCtx)
	if !ok || code != "paused_by_user" {
		t.Fatalf("code=%q ok=%v, want paused_by_user", code, ok)
	}
	if !strings.Contains(text, "frontier") || !strings.Contains(text, "transcript") {
		t.Fatalf("cause detail did not propagate: %q", text)
	}
}

func TestAbortReasonFallbacks(t *testing.T) {
	if _, _, _, ok := AbortReason(context.Background()); ok {
		t.Fatal("live context must not report an abort reason")
	}
	plain, cancel := context.WithCancel(context.Background())
	cancel()
	if code, _, _, ok := AbortReason(plain); !ok || code != "canceled_no_cause" {
		t.Fatalf("code=%q ok=%v, want canceled_no_cause", code, ok)
	}
}

func TestTerminalTextAbortedNamesCauseAndHangingTool(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortKilledByPlanner)
	trace := &runTrace{startedAt: time.Now().Add(-90 * time.Second)}
	trace.start("tool-1", "Bash", `{"command":"nmap -p- 10.0.0.1"}`)
	term := &harness.Terminal{
		Reason: harness.ReasonAbortedTools,
		Err:    context.Canceled,
		Turns:  7,
		Usage:  llm.Usage{InputTokens: 1200, OutputTokens: 340},
	}
	summary, detail := terminalText(ctx, term, trace)
	if !strings.Contains(summary, "planner") || strings.Contains(summary, "\n") {
		t.Fatalf("unexpected summary: %q", summary)
	}
	for _, want := range []string{"killed_by_planner", "aborted_tools", "7 turns", "Bash", "no result returned", "1200"} {
		if !strings.Contains(detail, want) {
			t.Errorf("detail missing %q:\n%s", want, detail)
		}
	}
}

func TestTerminalTextDirectCancellationAndPartialOutput(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortWorkPausedByUser)
	summary, detail := terminalText(ctx, &harness.Terminal{
		Err: context.Canceled, Text: "partial answer",
	}, &runTrace{startedAt: time.Now()})
	if !strings.Contains(summary, "paused") || !strings.Contains(detail, "work_paused_by_user") {
		t.Fatalf("direct cancellation lost cause: %q\n%s", summary, detail)
	}
	if !strings.Contains(detail, "context_canceled") || !strings.Contains(detail, "partial answer") {
		t.Fatalf("direct cancellation detail incomplete: %s", detail)
	}
}

func TestTerminalTextRendersShutdownCause(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortShutdown)
	code, short, _, ok := AbortReason(ctx)
	if !ok || code != "shutdown" || !strings.Contains(short, "shutting down") {
		t.Fatalf("shutdown cause = code %q short %q ok=%v", code, short, ok)
	}
	summary, detail := terminalText(ctx, &harness.Terminal{Reason: harness.ReasonAbortedTools}, &runTrace{startedAt: time.Now()})
	if !strings.Contains(summary, "Server shutting down") {
		t.Fatalf("shutdown summary not rendered: %q", summary)
	}
	if !strings.Contains(detail, "shutdown") || !strings.Contains(detail, "frontier") {
		t.Fatalf("shutdown detail missing named cause:\n%s", detail)
	}
}

func TestTerminalTextCompletedToolNotBlamed(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortTaskDeleted)
	trace := &runTrace{startedAt: time.Now()}
	trace.start("tool-1", "Read", `{"path":"/etc/hosts"}`)
	trace.done("tool-1")
	_, detail := terminalText(ctx, &harness.Terminal{Reason: harness.ReasonAbortedStreaming}, trace)
	if strings.Contains(detail, "no result returned") || !strings.Contains(detail, "returned normally") {
		t.Fatalf("completed tool was blamed:\n%s", detail)
	}
}
