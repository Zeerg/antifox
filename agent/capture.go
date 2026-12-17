package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"antifox/db"
	"antifox/engine/agentcore"
	"antifox/engine/harness"
	"antifox/engine/llm"
	"antifox/intercept"
)

// RunAttemptContext identifies one execution attempt within a durable intent
// run so intermediate retry attempts can be recorded without looking like the
// final result row.
type RunAttemptContext struct {
	Attempt     int
	MaxAttempts int
	RunID       int64
	Generation  int64
}

type runAttemptKey struct{}

// WithRunAttempt attaches attempt/run metadata to the context consumed by
// captureRunSession. Attempts beyond MaxAttempts are final attempts.
func WithRunAttempt(ctx context.Context, info RunAttemptContext) context.Context {
	if info.Attempt <= 0 {
		info.Attempt = 1
	}
	if info.MaxAttempts <= 0 {
		info.MaxAttempts = info.Attempt
	}
	return context.WithValue(ctx, runAttemptKey{}, info)
}

func runAttemptFrom(ctx context.Context) (RunAttemptContext, bool) {
	if ctx == nil {
		return RunAttemptContext{}, false
	}
	info, ok := ctx.Value(runAttemptKey{}).(RunAttemptContext)
	return info, ok
}

// intermediateModelErrorAttempt reports whether a model_error terminal event is
// a retryable intermediate attempt. Such attempts must be persisted as an
// "attempt" activity, not as a final "result" row.
func intermediateModelErrorAttempt(ctx context.Context, term *harness.Terminal) (RunAttemptContext, bool) {
	if term == nil || term.Reason != harness.ReasonModelError {
		return RunAttemptContext{}, false
	}
	info, ok := runAttemptFrom(ctx)
	if !ok || info.Attempt <= 0 || info.MaxAttempts <= 0 || info.Attempt >= info.MaxAttempts {
		return RunAttemptContext{}, false
	}
	return info, true
}

func modelErrorAttemptActivity(term *harness.Terminal, info RunAttemptContext) db.Activity {
	msg := "model_error"
	if term != nil && term.Err != nil {
		msg = term.Err.Error()
	}
	summary := fmt.Sprintf("attempt %d/%d (run %d) model_error: %s",
		info.Attempt, info.MaxAttempts, info.RunID, firstLine(msg, 200))
	var b strings.Builder
	fmt.Fprintf(&b, "- **Attempt**: %d/%d\n", info.Attempt, info.MaxAttempts)
	fmt.Fprintf(&b, "- **Run**: #%d (generation %d)\n", info.RunID, info.Generation)
	b.WriteString("- **Terminal reason**: `model_error`\n")
	fmt.Fprintf(&b, "- **Error**: `%s`\n", msg)
	if term != nil && strings.TrimSpace(term.Text) != "" {
		b.WriteString("- **Partial output before retry**:\n\n")
		b.WriteString(term.Text)
		b.WriteString("\n")
	}
	out := db.Activity{Kind: "attempt", IsError: true, Summary: firstLine(summary, 400), Detail: b.String()}
	if term != nil {
		u := term.Usage
		out.InputTokens = &u.InputTokens
		out.OutputTokens = &u.OutputTokens
		out.CacheReadTokens = &u.CacheReadTokens
		out.CacheWriteTokens = &u.CacheWriteTokens
	}
	return out
}

// captureRun drives one agent turn-to-completion over Session.Prompt and emits a
// coalesced ActivityRecord per execution step (tool_use / tool_result / text /
// thinking / result). It is shared by every LLM agent in the system (worker,
// planner, …) so their execution is visible instead of a black box — the old
// agentcore.Run discarded every event. The emitted records carry only
// Kind/Tool/ToolUseID/IsError/Summary/Detail; the caller's emit fills in
// IntentID/Worker. Returns the final assistant text + terminal error.
//
// KindText/KindThinking arrive as streaming deltas (one event per fragment); a
// contiguous run is coalesced into a single record so the trace shows whole
// messages, not dozens of fragments.
func captureRun(ctx context.Context, opts agentcore.Options, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)
	return captureRunSession(ctx, s, input, emit)
}

// captureRunSession is captureRun over an existing session, so a caller can run
// multiple prompts on the SAME conversation (e.g. a settlement round that reuses
// the worker's accumulated context after the main run hit max_turns).
func captureRunSession(ctx context.Context, s *agentcore.Session, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	ctx, auditTrace := intercept.WithTrace(ctx, input, nil)
	defer auditTrace.Finish()
	var reason harness.TerminalReason
	rec := func(r db.Activity) {
		if r.Kind == "text" || r.Kind == "tool_result" {
			auditTrace.Append(db.InterceptContextEntry{Kind: r.Kind, Tool: r.Tool, ToolUseID: r.ToolUseID, Text: r.Detail, IsError: r.IsError})
		}
		if emit != nil {
			emit(r)
		}
	}
	toolNames := map[string]string{} // tool_use id -> name, to label results
	lastTool := &runTrace{startedAt: time.Now()}

	var tbuf strings.Builder
	var tkind string
	flush := func() {
		if tbuf.Len() == 0 {
			return
		}
		s := strings.TrimSpace(tbuf.String())
		k := tkind
		tbuf.Reset()
		tkind = ""
		if s != "" {
			rec(db.Activity{Kind: k, Summary: firstLine(s, 200), Detail: s})
		}
	}
	addDelta := func(kind, text string) {
		if text == "" {
			return
		}
		if tkind != "" && tkind != kind {
			flush()
		}
		tkind = kind
		tbuf.WriteString(text)
	}

	var finalText string
	var rerr error
	for ev, err := range s.Prompt(ctx, input) {
		if err != nil {
			flush()
			if ctx.Err() != nil { // engine/user cancellation, not a provider failure
				sum, detail := terminalText(ctx, &harness.Terminal{Reason: reason, Err: ctx.Err()}, lastTool)
				rec(db.Activity{Kind: "result", Summary: firstLine(sum, 400), Detail: detail})
				return finalText, reason, ctx.Err()
			}
			rec(db.Activity{Kind: "result", IsError: true, Summary: "execution error: " + err.Error(), Detail: err.Error()})
			return finalText, reason, err
		}
		switch ev.Kind {
		case harness.KindToolUse:
			if ev.ToolUse == nil {
				continue
			}
			flush()
			toolNames[ev.ToolUse.ID] = ev.ToolUse.Name
			auditTrace.Start(ev.ToolUse.ID, ev.ToolUse.Name, ev.ToolUse.Input)
			in := string(ev.ToolUse.Input)
			lastTool.start(ev.ToolUse.ID, ev.ToolUse.Name, in)
			rec(db.Activity{Kind: "tool_use", Tool: ev.ToolUse.Name, ToolUseID: ev.ToolUse.ID,
				Summary: ev.ToolUse.Name + " " + firstLine(in, 200), Detail: in})
		case harness.KindToolResult:
			if ev.ToolResult == nil {
				continue
			}
			flush()
			out := blocksText(ev.ToolResult.Content)
			lastTool.done(ev.ToolResult.ToolUseID)
			auditTrace.Complete(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError)
			rec(db.Activity{Kind: "tool_result", Tool: toolNames[ev.ToolResult.ToolUseID], ToolUseID: ev.ToolResult.ToolUseID,
				IsError: ev.ToolResult.IsError, Summary: firstLine(out, 200), Detail: out})
		case harness.KindText:
			addDelta("text", ev.Text)
		case harness.KindThinking:
			addDelta("thinking", ev.Text)
		case harness.KindUsage:
			// live cumulative token usage (per model turn). Emitted as a non-rendered
			// "usage" activity carrying only the token fields; the UI uses the latest
			// one for a running session's live token count. Don't flush() here — the
			// buffered final-answer text must stay for the KindResult de-dup.
			if ev.Usage != nil {
				u := *ev.Usage
				rec(db.Activity{Kind: "usage",
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
			}
		case harness.KindResult:
			if ev.Terminal != nil {
				finalText = ev.Terminal.Text
				reason = ev.Terminal.Reason
				// the buffered tail text usually equals Terminal.Text (final answer);
				// drop it to avoid a duplicate record, the result row carries it.
				if tkind == "text" && strings.TrimSpace(tbuf.String()) == strings.TrimSpace(ev.Terminal.Text) {
					tbuf.Reset()
					tkind = ""
				}
				flush() // flush any trailing thinking / non-final text
				if info, ok := intermediateModelErrorAttempt(ctx, ev.Terminal); ok {
					rec(modelErrorAttemptActivity(ev.Terminal, info))
					if ev.Terminal.Err != nil {
						rerr = ev.Terminal.Err
					}
					continue
				}
				sum, detail := ev.Terminal.Text, ev.Terminal.Text
				if sum == "" || ev.Terminal.Reason == harness.ReasonAbortedTools || ev.Terminal.Reason == harness.ReasonAbortedStreaming {
					sum, detail = terminalText(ctx, ev.Terminal, lastTool)
				}
				u := ev.Terminal.Usage // cumulative token usage for this run
				rec(db.Activity{Kind: "result", IsError: ev.Terminal.Err != nil,
					Summary: firstLine(sum, 400), Detail: detail,
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
				if ev.Terminal.Err != nil {
					rerr = ev.Terminal.Err
				}
			}
		}
	}
	flush() // safety: any unflushed text if the stream ended without KindResult
	return finalText, reason, rerr
}

// blocksText concatenates the text of a tool-result's content blocks.
func blocksText(blocks []llm.ContentBlock) string {
	var b strings.Builder
	for _, bl := range blocks {
		if bl.Type == llm.BlockText && bl.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(bl.Text)
		}
	}
	return b.String()
}

// firstLine returns a single-line, length-capped preview for the summary column.
func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}
