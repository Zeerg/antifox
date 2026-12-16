package db

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestInterceptAuditCompletionAndExactExecutionLookup(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("intercept-audit-test", "intercept audit test", "validate correlation", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	exploration := d.Exploration(task.ExplorationID)
	intentID, err := exploration.AddIntent(map[string]any{"summary": "run one tool"}, 0, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	const toolUseID = "tool-use-exact-1"
	if _, err := exploration.AppendActivity(Activity{NodeID: &intentID, Worker: "worker", Kind: "tool_use", Tool: "Bash", ToolUseID: toolUseID, Detail: `{"command":"id"}`}); err != nil {
		t.Fatal(err)
	}
	if _, err := exploration.AppendActivity(Activity{NodeID: &intentID, Worker: "worker", Kind: "tool_result", Tool: "Bash", ToolUseID: toolUseID, Detail: "uid=0"}); err != nil {
		t.Fatal(err)
	}
	audit := &InterceptAudit{
		RunID: "run-exact-1", ToolUseID: toolUseID, Correlation: "exact", InputDigest: "digest",
		CapturedAt: time.Now().UTC(), InitialAction: "ask", ExecutionStatus: "not_started",
	}
	pendingID, err := d.CreateInterceptPendingWithAudit(0, 0, strconv.FormatInt(task.ID, 10), "worker", "Bash", []byte(`{"command":"id"}`), "review", audit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pendingID)
		_ = d.DeleteTask(task.ID)
	})
	resolved, err := d.ResolveInterceptAudit(pendingID, "allowed", "allow", "approved")
	if err != nil || !resolved {
		t.Fatalf("resolve allowed=%v err=%v", resolved, err)
	}
	resolved, err = d.ResolveInterceptAudit(pendingID, "denied", "deny", "late denial")
	if err != nil || resolved {
		t.Fatalf("second decision overwrote audit: resolved=%v err=%v", resolved, err)
	}
	if err := d.CompleteIntercept(pendingID, "run-exact-1", toolUseID, "succeeded", "uid=0", false); err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteIntercept(pendingID, "run-exact-1", toolUseID, "failed", "incorrect late result", false); err != nil {
		t.Fatal(err)
	}
	detail, err := d.GetInterceptDetail(pendingID)
	if err != nil || detail == nil || detail.Audit == nil {
		t.Fatalf("detail = %+v err=%v", detail, err)
	}
	if detail.Audit.EffectiveAction != "allow" || detail.Audit.ExecutionStatus != "succeeded" || detail.Audit.Output != "uid=0" || detail.Audit.DecisionReason != "approved" {
		t.Fatalf("completed audit = %+v", detail.Audit)
	}
	execution, err := d.GetInterceptExecution(pendingID)
	if err != nil {
		t.Fatal(err)
	}
	if execution.Session != "intent:"+strconv.FormatInt(intentID, 10) || len(execution.Items) != 2 || execution.Items[0].ToolUseID != toolUseID {
		t.Fatalf("execution = %+v", execution)
	}
}

func TestInterceptExecutionRejectsAmbiguousCorrelation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	pendingID, err := d.CreateInterceptPendingWithAudit(0, 0, "ambiguous-test", "worker", "Bash", []byte(`{}`), "review", &InterceptAudit{Correlation: "ambiguous", ToolUseID: "shared"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pendingID) })
	if _, err := d.GetInterceptExecution(pendingID); !errors.Is(err, ErrInterceptExecutionUnavailable) {
		t.Fatalf("ambiguous execution error = %v", err)
	}
}
