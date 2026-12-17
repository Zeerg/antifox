package intercept

import (
	"context"
	"testing"

	"antifox/db"
)

func TestTraceExactCorrelationAndCompletion(t *testing.T) {
	input := []byte(`{"command":"id"}`)
	ctx, trace := WithTrace(context.Background(), "run the authorized check", nil)
	trace.Start("call-1", "Bash", input)
	callCtx := WithCall(ctx, "Bash", input)
	audit := callCtx.Value(callKey{}).(db.InterceptAudit)
	if audit.Correlation != "exact" || audit.ToolUseID != "call-1" || audit.RunID == "" || audit.InputDigest != digestInput(input) {
		t.Fatalf("unexpected exact audit: %+v", audit)
	}
	var status, output string
	trace.bind("call-1", func(gotStatus, gotOutput string, _ bool) {
		status, output = gotStatus, gotOutput
	})
	trace.Complete("call-1", "uid=0", false)
	if status != "succeeded" || output != "uid=0" {
		t.Fatalf("completion status=%q output=%q", status, output)
	}
}

func TestTraceCompletesEveryAuditForSharedCall(t *testing.T) {
	_, trace := WithTrace(context.Background(), "", nil)
	trace.Start("call-1", "Bash", []byte(`{}`))
	var completions int
	trace.bind("call-1", func(string, string, bool) { completions++ })
	trace.bind("call-1", func(string, string, bool) { completions++ })
	trace.Complete("call-1", "done", false)
	if completions != 2 {
		t.Fatalf("completion callbacks = %d, want 2", completions)
	}
}

func TestTraceRefusesAmbiguousIdenticalCalls(t *testing.T) {
	input := []byte(`{"command":"id"}`)
	ctx, trace := WithTrace(context.Background(), "", nil)
	trace.Start("call-1", "Bash", input)
	trace.Start("call-2", "Bash", input)
	callCtx := WithCall(ctx, "Bash", input)
	audit := callCtx.Value(callKey{}).(db.InterceptAudit)
	if audit.Correlation != "ambiguous" || audit.ToolUseID != "" {
		t.Fatalf("ambiguous calls were guessed: %+v", audit)
	}
	trace.Complete("call-1", "first", false)
	trace.Finish() // must not panic or invent a completion for a claimed guess.
}

func TestTraceFinishMarksMissingResultUnknown(t *testing.T) {
	_, trace := WithTrace(context.Background(), "", nil)
	trace.Start("call-1", "Bash", []byte(`{}`))
	var status, output string
	trace.bind("call-1", func(gotStatus, gotOutput string, _ bool) {
		status, output = gotStatus, gotOutput
	})
	trace.Finish()
	if status != "unknown" || output == "" {
		t.Fatalf("missing result status=%q output=%q", status, output)
	}
}

func TestDigestCanonicalizesJSONFormatting(t *testing.T) {
	a := []byte(`{"b":2,"a":1}`)
	b := []byte("{\n  \"a\": 1, \"b\": 2\n}")
	if digestInput(a) != digestInput(b) {
		t.Fatal("equivalent JSON objects received different digests")
	}
	if digestInput(a) == digestInput([]byte(`{"a":2,"b":2}`)) {
		t.Fatal("different arguments received the same digest")
	}
}

func TestAuditForAllowDropsRawContextButKeepsModelInput(t *testing.T) {
	ctx, trace := WithTrace(context.Background(), "sensitive user text", nil)
	trace.Start("call-1", "Bash", []byte(`{}`))
	ctx = WithCall(ctx, "Bash", []byte(`{}`))
	decision := Decision{Action: "allow", ModelInput: []byte(`{"version":4}`), ModelFallback: true}
	audit := auditFor(ctx, decision, []byte(`{}`), "allowed")
	if audit.EffectiveAction != "allow" || audit.ExecutionStatus != "awaiting_result" {
		t.Fatalf("allow audit state = %+v", audit)
	}
	if audit.UserMessage != "" || len(audit.Context) != 0 || len(audit.ModelInput) == 0 || !audit.ModelFallback {
		t.Fatalf("allow retention boundary = %+v", audit)
	}
	denied := auditFor(ctx, Decision{Action: "deny"}, []byte(`{}`), "denied")
	if denied.ExecutionStatus != "not_executed" || denied.EffectiveAction != "deny" {
		t.Fatalf("denial audit state = %+v", denied)
	}
}
