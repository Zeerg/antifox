package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"antifox/engine/harness"
)

// runTrace retains the latest tool call so an interrupted result can identify
// work that had not returned when cancellation arrived.
type runTrace struct {
	startedAt time.Time
	id        string
	name      string
	input     string
	at        time.Time
	pending   bool
}

func (t *runTrace) start(id, name, input string) {
	t.id, t.name, t.input, t.at, t.pending = id, name, input, time.Now(), true
}

func (t *runTrace) done(id string) {
	if id == t.id {
		t.pending = false
	}
}

var reasonHint = map[harness.TerminalReason]string{
	harness.ReasonCompleted:         "The model ended normally without a text summary; use the recorded tool calls and graph writes as the result.",
	harness.ReasonMaxTurns:          "The turn budget was reached. Settlement ran and the intent is marked exhausted rather than complete.",
	harness.ReasonTimeout:           "The wall-clock budget was reached. Settlement ran and the intent is marked exhausted rather than complete.",
	harness.ReasonModelError:        "The model or provider failed after retries. Inspect the trace before retrying or changing approach.",
	harness.ReasonBlockingLimit:     "The context reached its hard limit before the request. Narrow the intent or reduce tool output.",
	harness.ReasonPromptTooLong:     "The prompt remained too long after context recovery was exhausted.",
	harness.ReasonImageError:        "The model does not support this turn's image content; use a vision-capable model or avoid image tool results.",
	harness.ReasonStopHookPrevented: "A Stop hook prevented normal termination and continuation did not succeed; inspect the task guard rules.",
	harness.ReasonHookStopped:       "A tool or hook stopped execution, for example an out-of-scope or forbidden command. Inspect the final tool result.",
	harness.ReasonAbortedStreaming:  "The run was cancelled while the model response was streaming.",
	harness.ReasonAbortedTools:      "The run was cancelled while a tool was executing.",
}

// terminalText renders an interrupted or otherwise textless terminal event into
// a compact summary and a detailed Markdown activity record.
func terminalText(ctx context.Context, term *harness.Terminal, trace *runTrace) (string, string) {
	reason := term.Reason
	aborted := reason == harness.ReasonAbortedStreaming || reason == harness.ReasonAbortedTools
	if reason == "" && ctx.Err() != nil {
		aborted = true
	}

	var summary string
	if aborted {
		_, short, _, ok := AbortReason(ctx)
		if !ok {
			short = "cancellation reason unavailable"
		}
		stage := "execution"
		switch reason {
		case harness.ReasonAbortedStreaming:
			stage = "model streaming"
		case harness.ReasonAbortedTools:
			stage = "tool execution"
		}
		summary = "(Run interrupted: " + short + "; stopped during " + stage + progressSuffix(term, trace) + "; incomplete)"
	} else if reason == harness.ReasonMaxTurns || reason == harness.ReasonTimeout {
		summary = "(Run budget reached (" + string(reason) + "); settlement wrote back findings" + progressSuffix(term, trace) + "; no text summary)"
	} else {
		summary = "(No text summary; terminal " + terminalReasonLabel(reason) + ": " + firstLine(terminalReasonHint(reason), 80) + ")"
	}

	var b strings.Builder
	b.WriteString(summary)
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "- **Terminal reason**: `%s` - %s\n", terminalReasonLabel(reason), terminalReasonHint(reason))
	if aborted {
		code, _, why, ok := AbortReason(ctx)
		if ok {
			fmt.Fprintf(&b, "- **Cancellation** (`%s`): %s\n", code, why)
		} else {
			b.WriteString("- **Cancellation**: reason unavailable\n")
		}
	}
	if term.Err != nil {
		fmt.Fprintf(&b, "- **Underlying error**: `%v`\n", term.Err)
	}
	if aborted && strings.TrimSpace(term.Text) != "" {
		b.WriteString("- **Partial output before cancellation**:\n\n")
		b.WriteString(term.Text)
		b.WriteString("\n\n")
	}
	if term.Turns > 0 {
		fmt.Fprintf(&b, "- **Model turns**: %d\n", term.Turns)
	}
	if !trace.startedAt.IsZero() {
		fmt.Fprintf(&b, "- **Run duration**: %s\n", roundDur(time.Since(trace.startedAt)))
	}
	if usage := term.Usage; usage.InputTokens+usage.OutputTokens+usage.CacheReadTokens+usage.CacheWriteTokens > 0 {
		fmt.Fprintf(&b, "- **Tokens**: input %d / output %d / cache read %d / cache write %d\n",
			usage.InputTokens, usage.OutputTokens, usage.CacheReadTokens, usage.CacheWriteTokens)
	}
	if trace.name == "" {
		b.WriteString("- **Tools**: no tool call was started during this run\n")
	} else if trace.pending {
		fmt.Fprintf(&b, "- **Tool in flight at interruption**: `%s` (running for %s; **no result returned**)\n\n  ```json\n  %s\n  ```\n",
			trace.name, roundDur(time.Since(trace.at)), firstLine(trace.input, 300))
	} else {
		fmt.Fprintf(&b, "- **Last tool before interruption**: `%s` (returned normally)\n", trace.name)
	}
	return summary, b.String()
}

func terminalReasonLabel(reason harness.TerminalReason) string {
	if reason == "" {
		return "context_canceled"
	}
	return string(reason)
}

func terminalReasonHint(reason harness.TerminalReason) string {
	if hint := reasonHint[reason]; hint != "" {
		return hint
	}
	if reason == "" {
		return "The run context was cancelled before the harness emitted a terminal event."
	}
	return "Unknown terminal reason; add an explanation when the harness introduces this value."
}

func progressSuffix(term *harness.Terminal, trace *runTrace) string {
	var parts []string
	if term.Turns > 0 {
		parts = append(parts, fmt.Sprintf("%d turns", term.Turns))
	}
	if !trace.startedAt.IsZero() {
		parts = append(parts, roundDur(time.Since(trace.startedAt)))
	}
	if len(parts) == 0 {
		return ""
	}
	return " after " + strings.Join(parts, " / ")
}

func roundDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	case d < time.Hour:
		return d.Round(time.Second).String()
	default:
		return d.Round(time.Minute).String()
	}
}
