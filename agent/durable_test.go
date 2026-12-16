package agent

import (
	"context"
	"errors"
	"iter"
	"strings"
	"testing"

	"antifox/db"
	"antifox/engine/agentcore"
	"antifox/engine/harness"
	"antifox/engine/llm"
)

type modelErrorProvider struct{}

func (modelErrorProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, errors.New("provider returned 503"))
	}
}

func (modelErrorProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("provider returned 503")
}

func TestIntermediateModelErrorAttemptIsAttemptNotResult(t *testing.T) {
	runAttempt := RunAttemptContext{Attempt: 1, MaxAttempts: 3, RunID: 42, Generation: 7}
	ctx := WithRunAttempt(context.Background(), runAttempt)
	term := &harness.Terminal{Reason: harness.ReasonModelError, Err: errors.New("503")}

	info, ok := intermediateModelErrorAttempt(ctx, term)
	if !ok {
		t.Fatal("attempt 1/3 model_error must classify as intermediate")
	}
	act := modelErrorAttemptActivity(term, info)
	if act.Kind != "attempt" || !act.IsError {
		t.Fatalf("intermediate activity = %+v, want kind=attempt is_error=true", act)
	}
	for _, want := range []string{"attempt 1/3", "run 42"} {
		if !strings.Contains(act.Summary, want) {
			t.Fatalf("attempt summary missing %q: %q", want, act.Summary)
		}
	}
	for _, want := range []string{"#42", "generation 7", "503"} {
		if !strings.Contains(act.Detail, want) {
			t.Fatalf("attempt detail missing %q:\n%s", want, act.Detail)
		}
	}

	if _, ok := intermediateModelErrorAttempt(
		WithRunAttempt(context.Background(), RunAttemptContext{Attempt: 3, MaxAttempts: 3, RunID: 42}),
		term,
	); ok {
		t.Fatal("final model_error attempt must remain a final result")
	}
	if _, ok := intermediateModelErrorAttempt(ctx, &harness.Terminal{Reason: harness.ReasonCompleted}); ok {
		t.Fatal("non model_error attempt must not be downgraded")
	}
	if _, ok := intermediateModelErrorAttempt(context.Background(), term); ok {
		t.Fatal("unscoped attempt must retain legacy result behavior")
	}
}

func TestAttemptRowsDoNotReplaceLatestResultReader(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	expID, err := d.CreateExploration("retry visibility", "keep latest result")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	intentID, err := store.AddIntent(map[string]any{"summary": "retry output"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(db.Activity{NodeID: &intentID, Kind: "result", Summary: "final", Detail: "final-result"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(db.Activity{NodeID: &intentID, Kind: "attempt", IsError: true,
		Summary: "attempt 1/3 (run 7) model_error: 503", Detail: "retry in progress"}); err != nil {
		t.Fatal(err)
	}
	got := workerOutputForTrigger(store, intentID)
	if got != "final-result" {
		t.Fatalf("latest result reader saw retry row as final result: %q", got)
	}
	latest, err := store.LatestNodeActivity(intentID, "result")
	if err != nil || latest == nil || latest.Kind != "result" || latest.Summary != "final" {
		t.Fatalf("latest result activity = %+v, err=%v", latest, err)
	}
}

func TestCaptureEmitsAttemptRowsForRetriesAndResultOnlyWhenFinal(t *testing.T) {
	runCapture := func(ctx context.Context, attempt, maxAttempts int) []db.Activity {
		t.Helper()
		ctx = WithRunAttempt(ctx, RunAttemptContext{
			Attempt: attempt, MaxAttempts: maxAttempts, RunID: 99, Generation: 3,
		})
		s := agentcore.NewSession(agentcore.Options{Provider: modelErrorProvider{}})
		defer s.Close()
		var got []db.Activity
		_, reason, _ := captureRunSession(ctx, s, "probe", func(a db.Activity) {
			got = append(got, a)
		})
		if reason != harness.ReasonModelError {
			t.Fatalf("attempt %d reason = %q, want model_error", attempt, reason)
		}
		return got
	}

	intermediate := runCapture(context.Background(), 1, 3)
	var sawAttempt bool
	for _, a := range intermediate {
		if a.Kind == "result" {
			t.Fatalf("intermediate model_error emitted a final result row: %+v", a)
		}
		if a.Kind == "attempt" {
			sawAttempt = true
			if !strings.Contains(a.Summary, "attempt 1/3") || !strings.Contains(a.Summary, "run 99") {
				t.Fatalf("attempt row missing attempt/run metadata: %q", a.Summary)
			}
		}
	}
	if !sawAttempt {
		t.Fatalf("intermediate model_error did not emit an attempt row: %+v", intermediate)
	}

	final := runCapture(context.Background(), 3, 3)
	var sawResult bool
	for _, a := range final {
		if a.Kind == "attempt" {
			t.Fatalf("final model_error emitted an intermediate attempt row: %+v", a)
		}
		if a.Kind == "result" {
			sawResult = true
			if !a.IsError {
				t.Fatalf("final model_error result lost error semantics: %+v", a)
			}
		}
	}
	if !sawResult {
		t.Fatalf("final model_error did not emit a result row: %+v", final)
	}
}
