package agent

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"antifox/db"
	"antifox/engine/harness"
	"antifox/engine/llm"
	"antifox/engine/transcript"
)

type workerResumeProvider struct {
	mu              sync.Mutex
	intentID        int64
	calls           int
	recordFactCalls int
	sawResume       bool
}

func (p *workerResumeProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.calls++
	call := p.calls
	hasPriorResult := false
	hasContinuation := false
	for _, message := range req.Messages {
		if message.Role == llm.RoleUser && strings.Contains(message.Text(), "Continue executing the same intent") {
			hasContinuation = true
		}
		for _, block := range message.Content {
			if block.Type == llm.BlockToolResult && block.ToolUseID == "fact-once" {
				hasPriorResult = true
			}
		}
	}
	if hasPriorResult && hasContinuation {
		p.sawResume = true
	}
	p.mu.Unlock()

	return func(yield func(llm.StreamEvent, error) bool) {
		if call == 1 {
			p.mu.Lock()
			p.recordFactCalls++
			p.mu.Unlock()
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "fact-once", ToolName: "record_fact"}, nil)
			input := fmt.Sprintf(`{"summary":"durable progress before pause","detail":"the first run completed this write","evidence":"test probe returned once","confidence":"observed","intent_id":%d}`, p.intentID)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: input}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			return
		}
		if !hasPriorResult || !hasContinuation {
			// A second call in the interrupted run must honor cancellation. If the
			// harness stopped before making that call, the resumed run can be call 2.
			<-ctx.Done()
			yield(llm.StreamEvent{}, ctx.Err())
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "finished only the remaining work"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *workerResumeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("unexpected non-streaming call")
}

func TestWorkerResumeReusesTranscriptWithoutRepeatingCompletedWrite(t *testing.T) {
	d := testDB(t)
	task, err := d.CreateTask("worker resume", "worker resume", "verify transcript continuation", "", nil, 0)
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_ = d.Close()
	})
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "record one fact and continue"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}

	base := t.TempDir()
	tx := transcript.NewStore(filepath.Join(base, "transcripts"))
	provider := &workerResumeProvider{intentID: intentID}
	worker := NewWorker(provider, "test-model", base, tx, 0, 0)
	runCtx, cancelRun := context.WithCancelCause(context.Background())
	defer cancelRun(nil)
	emit := func(activity db.Activity) {
		if activity.Kind == "tool_result" && activity.Tool == "record_fact" && !activity.IsError {
			cancelRun(AbortWorkPausedByUser)
		}
	}
	_, _, err = worker.Execute(runCtx, "work#1", task.ID, d.Assets(), store, intent, nil, emit, nil)
	if err == nil {
		t.Fatal("first run should be interrupted after its durable write")
	}

	facts, err := store.FactsYielded(intentID)
	if err != nil || len(facts) != 1 {
		t.Fatalf("first run facts = %v, err=%v; want exactly one", facts, err)
	}
	transcriptBytes, err := os.ReadFile(tx.MainPath(WorkerSessionID(store.ID(), intentID)))
	if err != nil || !strings.Contains(string(transcriptBytes), "fact-once") {
		t.Fatalf("persisted transcript missing completed tool call: %v\n%s", err, transcriptBytes)
	}

	resumedWorker := NewWorker(provider, "test-model", base, tx, 0, 0)
	reason, _, err := resumedWorker.Execute(context.Background(), "work#2", task.ID, d.Assets(), store, intent, nil, nil, nil)
	if err != nil || reason != harness.ReasonCompleted {
		t.Fatalf("resumed run reason=%q err=%v", reason, err)
	}
	provider.mu.Lock()
	recordFactCalls := provider.recordFactCalls
	sawResume := provider.sawResume
	provider.mu.Unlock()
	if recordFactCalls != 1 {
		t.Fatalf("record_fact model calls = %d, want 1; completed work was repeated", recordFactCalls)
	}
	if !sawResume {
		t.Fatal("resumed provider request did not include the prior tool result and continuation")
	}
	facts, err = store.FactsYielded(intentID)
	if err != nil || len(facts) != 1 {
		t.Fatalf("facts after resume = %v, err=%v; completed write was duplicated", facts, err)
	}

	runDir := ensureRunDir(base, task.ID, intentID)
	if info, err := os.Stat(runDir); err != nil || !info.IsDir() {
		t.Fatalf("per-intent run directory missing at %s: %v", runDir, err)
	}
	otherDir := ensureRunDir(base, task.ID, intentID+1)
	if runDir == otherDir || filepath.Base(runDir) != fmt.Sprintf("i%d", intentID) {
		t.Fatalf("intent run directories collide: %q and %q", runDir, otherDir)
	}
}
