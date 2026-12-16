package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"antifox/agent"
	"antifox/db"
	"antifox/engagement/delivery"
)

func newCompletionTestTask(t *testing.T, name string) (*Manager, *Engine, *Task) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	task, err := m.CreateTask(name, name, "complete with evidence", "", nil, 0)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.DeleteTask(task.ID)
		_ = m.Close()
	})
	return m, NewEngine(m), task
}

func taskIntID(t *testing.T, task *Task) int64 {
	t.Helper()
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || id <= 0 {
		t.Fatalf("invalid task id %q: %v", task.ID, err)
	}
	return id
}

func addCompletionTestFact(t *testing.T, store *db.ExplorationStore, summary string) int64 {
	t.Helper()
	id, err := store.AddNode(db.KindFact, map[string]any{
		"summary": summary, "detail": "observed evidence for " + summary, "evidence": "command output", "confidence": "observed",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func approveGoalAchieved(t *testing.T, m *Manager, task *Task, text string) int64 {
	t.Helper()
	goalID, err := task.Store.AddGoal(map[string]any{"text": text}, "test")
	if err != nil {
		t.Fatal(err)
	}
	factID := addCompletionTestFact(t, task.Store, "evidence for "+text)
	if _, err := m.pg.ProposeGoalConclusion(taskIntID(t, task), goalID, db.GoalOutcomeAchieved, "evidence supports goal", "planner", []int64{factID}); err != nil {
		t.Fatal(err)
	}
	return goalID
}

func declareCompletionTestDeliverable(t *testing.T, m *Manager, task *Task, intentID int64, relPath string, data []byte) (*db.Deliverable, string, int64) {
	t.Helper()
	root := agent.RunDir(m.dir, taskIntID(t, task), intentID)
	full := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatal(err)
	}
	size, sha, err := delivery.HashFile(full)
	if err != nil {
		t.Fatal(err)
	}
	dl, err := m.pg.DeclareDeliverable(taskIntID(t, task), intentID, relPath, "worker", size, sha)
	if err != nil {
		t.Fatal(err)
	}
	return dl, sha, size
}

func TestWorkspaceDeliverableSnapshotterUsesRunDirAndStablePerTaskDir(t *testing.T) {
	dataDir := t.TempDir()
	root := agent.RunDir(dataDir, 7, 11)
	if err := os.MkdirAll(filepath.Join(root, "deliverables"), 0o755); err != nil {
		t.Fatal(err)
	}
	content := []byte("worker deliverable bytes\n")
	if err := os.WriteFile(filepath.Join(root, "deliverables", "report.md"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	snap, err := workspaceDeliverableSnapshotter(dataDir)(7, 11, "deliverables/report.md")
	if err != nil {
		t.Fatal(err)
	}
	dest := deliverableSnapshotDir(dataDir, 7)
	size, sha, err := delivery.HashFile(filepath.Join(root, "deliverables", "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	if snap.SourcePath != "deliverables/report.md" || snap.Size != size || snap.SHA256 != sha {
		t.Fatalf("snapshot = %+v, want source/hash/size %s/%s/%d", snap, "deliverables/report.md", sha, size)
	}
	if err := delivery.Verify(snap, dest); err != nil {
		t.Fatalf("snapshot does not verify in stable per-task dir %q: %v", dest, err)
	}
	if _, err := workspaceDeliverableSnapshotter(dataDir)(7, 12, "deliverables/report.md"); err == nil {
		t.Fatal("snapshot resolved another intent's run dir")
	}
}

func TestModelMetAloneCannotMarkTaskDone(t *testing.T) {
	m, engine, task := newCompletionTestTask(t, "model-met-alone")
	goalID, err := task.Store.AddGoal(map[string]any{"text": "still open"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	engine.handlePlannerMet(context.Background(), task, "model claims success")
	pt, err := m.pg.GetTask(taskIntID(t, task))
	if err != nil || pt == nil {
		t.Fatalf("get task: %+v %v", pt, err)
	}
	if pt.Status == "done" || pt.CompletionID != "" {
		t.Fatalf("model met alone completed task: status=%q completion_id=%q", pt.Status, pt.CompletionID)
	}
	manifest, err := m.pg.GetCompletionManifest(taskIntID(t, task))
	if err != nil || manifest != nil {
		t.Fatalf("manifest created without evidence: %+v err=%v", manifest, err)
	}
	goal, err := task.Store.GetNode(goalID)
	if err != nil || goal == nil || goal.State != "open" {
		t.Fatalf("goal mutated by model met: %+v err=%v", goal, err)
	}
}

func TestProofFinalizationBlocksUnverifiedDeliverable(t *testing.T) {
	m, engine, task := newCompletionTestTask(t, "proof-unverified-block")
	if ok, err := m.pg.SetTaskProofContract(taskIntID(t, task), db.TaskModeProof, 3); err != nil || !ok {
		t.Fatalf("set proof contract: %v %v", ok, err)
	}
	approveGoalAchieved(t, m, task, "deliver report")

	ev, err := engine.finalizeTaskCompletion(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Finalized || !strings.Contains(strings.ToLower(ev.Reason), "deliverable") {
		t.Fatalf("proof task without deliverables finalized=%v reason=%q", ev.Finalized, ev.Reason)
	}

	intentID, err := task.Store.AddIntent(map[string]any{"summary": "produce report"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	dl, _, _ := declareCompletionTestDeliverable(t, m, task, intentID, "deliverables/report.md", []byte("proof report contents\n"))
	engine.handlePlannerMet(context.Background(), task, "report ready")
	pt, _ := m.pg.GetTask(taskIntID(t, task))
	if pt.Status == "done" || pt.CompletionID != "" {
		t.Fatalf("unverified deliverable allowed completion: %+v", pt)
	}
	if pt.Status != "awaiting_acknowledgement" {
		t.Fatalf("waiting task status=%q, want awaiting_acknowledgement", pt.Status)
	}
	if manifest, _ := m.pg.GetCompletionManifest(taskIntID(t, task)); manifest != nil {
		t.Fatalf("manifest created for unverified deliverable: %+v", manifest)
	}
	deliverables, err := m.pg.ListDeliverables(taskIntID(t, task))
	if err != nil || len(deliverables) != 1 || deliverables[0].ID != dl.ID || deliverables[0].VerificationStatus != db.DeliverableUnverified {
		t.Fatalf("unverified declaration was mutated: %+v err=%v", deliverables, err)
	}
}

func TestFinalizationSnapshotsManifestThenDoneIdempotent(t *testing.T) {
	m, engine, task := newCompletionTestTask(t, "finalize-success")
	if ok, err := m.pg.SetTaskProofContract(taskIntID(t, task), db.TaskModeProof, 3); err != nil || !ok {
		t.Fatalf("set proof contract: %v %v", ok, err)
	}
	approveGoalAchieved(t, m, task, "deliver report")
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "produce report"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("immutable proof report\n")
	dl, sha, size := declareCompletionTestDeliverable(t, m, task, intentID, "deliverables/report.md", content)
	if ok, err := m.pg.VerifyDeliverable(taskIntID(t, task), dl.ID, "operator", sha); err != nil || !ok {
		t.Fatalf("verify deliverable: %v %v", ok, err)
	}

	ev, err := engine.finalizeTaskCompletion(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	if !ev.Finalized || ev.ManifestID == "" || ev.Result != db.GoalOutcomeAchieved {
		t.Fatalf("finalization = %+v", ev)
	}
	pt, _ := m.pg.GetTask(taskIntID(t, task))
	if pt.Status != "done" || pt.CompletionID != ev.ManifestID || pt.CompletionResult != db.GoalOutcomeAchieved {
		t.Fatalf("task after finalization = %+v", pt)
	}
	manifest, err := m.pg.GetCompletionManifest(taskIntID(t, task))
	if err != nil || manifest == nil {
		t.Fatalf("manifest = %+v err=%v", manifest, err)
	}
	if manifest.ID != ev.ManifestID || len(manifest.Files) != 1 {
		t.Fatalf("manifest header/files = %+v", manifest)
	}
	f := manifest.Files[0]
	if f.SourcePath != "deliverables/report.md" || f.SHA256 != sha || f.Size != size ||
		f.ProducingIntentID != intentID || f.VerificationStatus != db.DeliverableVerified {
		t.Fatalf("manifest file = %+v", f)
	}
	snapDir := deliverableSnapshotDir(m.dir, taskIntID(t, task))
	if !filepath.IsAbs(snapDir) || !strings.HasPrefix(snapDir, m.dir) {
		t.Fatalf("snapshot dir %q is not stable under manager data dir %q", snapDir, m.dir)
	}
	stored := filepath.Join(snapDir, filepath.FromSlash(f.StoredPath))
	data, err := os.ReadFile(stored)
	if err != nil || !bytes.Equal(data, content) {
		t.Fatalf("snapshot file %q = %q err=%v", stored, data, err)
	}
	if err := delivery.Verify(delivery.Snapshot{SourcePath: f.SourcePath, StoredPath: f.StoredPath, Size: f.Size, SHA256: f.SHA256}, snapDir); err != nil {
		t.Fatalf("snapshot verify: %v", err)
	}

	// Repeated planner rounds / finalization attempts must reuse the manifest.
	engine.handlePlannerMet(context.Background(), task, "repeat")
	ev2, err := engine.finalizeTaskCompletion(context.Background(), task)
	if err != nil || !ev2.Finalized || ev2.ManifestID != ev.ManifestID {
		t.Fatalf("idempotent finalization = %+v err=%v", ev2, err)
	}
	var count int
	if err := m.pg.QueryRow(`SELECT count(*) FROM task_completions WHERE task_id=$1`, taskIntID(t, task)).Scan(&count); err != nil || count != 1 {
		t.Fatalf("completion manifests=%d err=%v, want 1", count, err)
	}
	if err := m.pg.QueryRow(`SELECT count(*) FROM task_completion_files WHERE completion_id=$1`, manifest.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("completion files=%d err=%v, want 1", count, err)
	}
}

func TestChangedVerifiedSourceBlocksFinalizationThenRetries(t *testing.T) {
	m, engine, task := newCompletionTestTask(t, "finalize-changed-source")
	if ok, err := m.pg.SetTaskProofContract(taskIntID(t, task), db.TaskModeProof, 3); err != nil || !ok {
		t.Fatalf("set proof contract: %v %v", ok, err)
	}
	approveGoalAchieved(t, m, task, "deliver report")
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "produce report"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	original := []byte("original verified deliverable\n")
	dl, sha, _ := declareCompletionTestDeliverable(t, m, task, intentID, "deliverables/report.md", original)
	if ok, err := m.pg.VerifyDeliverable(taskIntID(t, task), dl.ID, "operator", sha); err != nil || !ok {
		t.Fatalf("verify deliverable: %v %v", ok, err)
	}
	full := filepath.Join(agent.RunDir(m.dir, taskIntID(t, task), intentID), "deliverables", "report.md")
	if err := os.WriteFile(full, []byte("tampered contents after verification\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if ev, err := engine.finalizeTaskCompletion(context.Background(), task); err == nil {
		t.Fatalf("changed verified source finalized: %+v", ev)
	}
	pt, _ := m.pg.GetTask(taskIntID(t, task))
	if pt.Status == "done" || pt.CompletionID != "" {
		t.Fatalf("changed verified source completed task: %+v", pt)
	}
	if manifest, _ := m.pg.GetCompletionManifest(taskIntID(t, task)); manifest != nil {
		t.Fatalf("manifest created for changed verified source: %+v", manifest)
	}
	engine.handlePlannerMet(context.Background(), task, "retry")
	pt, _ = m.pg.GetTask(taskIntID(t, task))
	if isTerminalStatus(pt.Status) || pt.Status == "done" {
		t.Fatalf("failed finalization left task terminal: %+v", pt)
	}

	if err := os.WriteFile(full, original, 0o644); err != nil {
		t.Fatal(err)
	}
	ev, err := engine.finalizeTaskCompletion(context.Background(), task)
	if err != nil || !ev.Finalized {
		t.Fatalf("restored source finalization = %+v err=%v", ev, err)
	}
	pt, _ = m.pg.GetTask(taskIntID(t, task))
	if pt.Status != "done" || pt.CompletionID != ev.ManifestID {
		t.Fatalf("restored source task = %+v", pt)
	}
}

func TestProofBudgetExhaustionPreventsPlannerCallAndNegativeConclusion(t *testing.T) {
	m, engine, task := newCompletionTestTask(t, "proof-budget-exhaustion")
	if ok, err := m.pg.SetTaskProofContract(taskIntID(t, task), db.TaskModeProof, 1); err != nil || !ok {
		t.Fatalf("set proof contract: %v %v", ok, err)
	}
	if _, err := task.Store.AddGoal(map[string]any{"text": "unproven goal"}, "test"); err != nil {
		t.Fatal(err)
	}
	engine.UseLLM(agent.NewPlanner(nil, "", m.dir, nil, 0, 0), nil)
	calls := 0
	engine.planOverride = func(ctx context.Context, taskID int64) (bool, string, error) {
		calls++
		return false, "", nil
	}
	if token := engine.startTaskExecution(task); token == "" {
		t.Fatal("failed to start task execution")
	}

	engine.performPlannerRound(context.Background(), task, "test")
	if calls != 1 {
		t.Fatalf("planner calls after allowed round = %d, want 1", calls)
	}
	pt, _ := m.pg.GetTask(taskIntID(t, task))
	if pt.PlannerRoundsUsed != 1 {
		t.Fatalf("planner_rounds_used=%d, want 1", pt.PlannerRoundsUsed)
	}
	if pt.Status != "running" {
		t.Fatalf("status after allowed round=%q, want running", pt.Status)
	}

	engine.performPlannerRound(context.Background(), task, "test")
	if calls != 1 {
		t.Fatalf("exhausted budget called planner model: calls=%d", calls)
	}
	pt, _ = m.pg.GetTask(taskIntID(t, task))
	if pt.Status != "timeout" || pt.LifecycleReason != "proof_budget_exhausted" {
		t.Fatalf("task after budget exhaustion = %+v, want timeout/proof_budget_exhausted", pt)
	}
	var conclusions int
	if err := m.pg.QueryRow(`SELECT count(*) FROM task_goal_conclusions WHERE task_id=$1`, taskIntID(t, task)).Scan(&conclusions); err != nil || conclusions != 0 {
		t.Fatalf("budget exhaustion created conclusions=%d err=%v, want 0", conclusions, err)
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil || len(intents) != 0 {
		t.Fatalf("budget exhaustion dispatched intents=%d err=%v", len(intents), err)
	}

	// Endgame timeout planner path uses the same budget gate and must skip the
	// model when the single allowed round is already consumed.
	m2, endgameEngine, endgameTask := newCompletionTestTask(t, "proof-endgame-exhaustion")
	if ok, err := m2.pg.SetTaskProofContract(taskIntID(t, endgameTask), db.TaskModeProof, 1); err != nil || !ok {
		t.Fatalf("set endgame proof contract: %v %v", ok, err)
	}
	if _, err := endgameTask.Store.AddGoal(map[string]any{"text": "unproven endgame goal"}, "test"); err != nil {
		t.Fatal(err)
	}
	endgameEngine.UseLLM(agent.NewPlanner(nil, "", m2.dir, nil, 0, 0), nil)
	endgameCalls := 0
	endgameEngine.planOverride = func(ctx context.Context, taskID int64) (bool, string, error) {
		endgameCalls++
		return true, "asserted met", nil
	}
	if allowed, _, _, err := m2.pg.ReservePlannerRound(taskIntID(t, endgameTask)); err != nil || !allowed {
		t.Fatalf("reserve endgame round: %v %v", allowed, err)
	}
	if met := endgameEngine.runFinalPlannerRound(context.Background(), endgameTask); met || endgameCalls != 0 {
		t.Fatalf("exhausted endgame called model: met=%v calls=%d", met, endgameCalls)
	}
	if err := m2.pg.QueryRow(`SELECT count(*) FROM task_goal_conclusions WHERE task_id=$1`, taskIntID(t, endgameTask)).Scan(&conclusions); err != nil || conclusions != 0 {
		t.Fatalf("endgame exhaustion created conclusions=%d err=%v", conclusions, err)
	}
}

func TestCompletionAPIActorRequiredAndReviewWakesCompletion(t *testing.T) {
	// Actor/authentication required even without a database.
	mux := http.NewServeMux()
	(&Server{}).RegisterCompletionAPI(mux, func(*http.Request) (string, bool) { return "", false })
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/tasks/1/goal-conclusions/2/review"},
		{http.MethodPost, "/api/tasks/1/deliverables/2/verify"},
		{http.MethodDelete, "/api/tasks/1/deliverables/2"},
		{http.MethodGet, "/api/tasks/1/completion/manifest"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"approve":true}`))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without actor = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}
	// Nil actorOf falls back to CurrentAccess, which is absent here.
	nilMux := http.NewServeMux()
	(&Server{}).RegisterCompletionAPI(nilMux, nil)
	rec := httptest.NewRecorder()
	nilMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/tasks/1/completion/manifest", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("nil actorOf without auth context = %d, want 401", rec.Code)
	}

	// Review through the authenticated server route wakes completion and creates
	// the immutable manifest without dispatching a new intent.
	m, _, task := newCompletionTestTask(t, "api-review-wakes")
	if err := m.pg.BootstrapRBAC("", true); err != nil {
		t.Fatal(err)
	}
	username := "completion-test-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	u, err := m.pg.CreateRBACUser(username, "", "unused", true, []string{db.RBACRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteRBACUser(u.ID)
	key := []byte("01234567890123456789012345678901")
	server := &Server{m: m, engine: NewEngine(m), ctx: context.Background(), jwtKey: key}
	apiMux := http.NewServeMux()
	server.RegisterCompletionAPI(apiMux, completionActorFromAccess)
	handler := server.requireAuth(apiMux)
	tok, err := signJWT(key, u.ID, u.Username)
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated route is rejected by the auth middleware.
	unauth := httptest.NewRecorder()
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/goal-conclusions/1/review", strings.NewReader(`{"approve":true}`))
	handler.ServeHTTP(unauth, unauthReq)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated review = %d, want 401", unauth.Code)
	}

	goalID, err := task.Store.AddGoal(map[string]any{"text": "negative goal"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	factID := addCompletionTestFact(t, task.Store, "observed negative scope evidence")
	neg, err := m.pg.ProposeGoalConclusion(taskIntID(t, task), goalID, db.GoalOutcomeNotAchieved, "tested with observed evidence", "planner", []int64{factID})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/tasks/" + task.ID + "/goal-conclusions/" + strconv.FormatInt(neg.ID, 10) + "/review"
	body, _ := json.Marshal(map[string]any{"approve": true, "note": "operator approved"})
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("review approval = %d (%s)", rec.Code, rec.Body.String())
	}
	pt, _ := m.pg.GetTask(taskIntID(t, task))
	if pt.Status != "done" || pt.CompletionID == "" || pt.CompletionResult != db.GoalOutcomeNotAchieved {
		t.Fatalf("review did not wake completion: %+v", pt)
	}
	manifest, err := m.pg.GetCompletionManifest(taskIntID(t, task))
	if err != nil || manifest == nil {
		t.Fatalf("manifest after review = %+v err=%v", manifest, err)
	}
	if manifest.ID != pt.CompletionID || manifest.Result != db.GoalOutcomeNotAchieved {
		t.Fatalf("manifest = %+v task completion=%q", manifest, pt.CompletionID)
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil || len(intents) != 0 {
		t.Fatalf("review completion created intents=%d err=%v", len(intents), err)
	}
}
