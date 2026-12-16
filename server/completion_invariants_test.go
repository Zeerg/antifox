package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"antifox/agent"
	"antifox/db"
	"antifox/engagement/delivery"
)

func declareCompletionTestSnapshotDeliverable(t *testing.T, m *Manager, task *Task, intentID int64, relPath string, data []byte) (*db.Deliverable, delivery.Snapshot) {
	t.Helper()
	root := agent.RunDir(m.dir, taskIntID(t, task), intentID)
	full := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatal(err)
	}
	snap, err := workspaceDeliverableSnapshotter(m.dir)(taskIntID(t, task), intentID, relPath)
	if err != nil {
		t.Fatal(err)
	}
	dl, err := m.pg.DeclareDeliverableWithSnapshot(taskIntID(t, task), intentID, snap.SourcePath, "worker", snap.Size, snap.SHA256, snap.StoredPath, snap.Size, snap.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return dl, snap
}

func TestStaleEngineMapTokenCannotSettleDoneOrAwaiting(t *testing.T) {
	m, engine, task := newCompletionTestTask(t, "stale-map-token")
	taskID := taskIntID(t, task)
	oldToken := engine.startTaskExecution(task)
	if oldToken == "" {
		t.Fatal("startTaskExecution returned empty token")
	}
	newerDBToken := "run-newer-db-token"
	if ok, err := m.pg.BeginTaskExecution(taskID, newerDBToken); err != nil || !ok {
		t.Fatalf("rotate DB token: %v %v", ok, err)
	}
	if got := engine.taskToken(task.ID); got != oldToken {
		t.Fatalf("engine map token changed unexpectedly: got %q want %q", got, oldToken)
	}

	if err := engine.markTaskCompletionDone(task, "goal_met", newerDBToken); err == nil {
		t.Fatal("stale engine map token marked task done")
	}
	if err := engine.persistCompletionPendingFenced(task, true, "awaiting operator", newerDBToken, true); err == nil {
		t.Fatal("stale engine map token marked task awaiting_acknowledgement")
	}
	if err := engine.persistCompletionPending(task, true, "awaiting operator"); err == nil {
		t.Fatal("stale engine map token persisted awaiting via unfenced fallback")
	}

	approveGoalAchieved(t, m, task, "goal for stale token")
	if ev, err := engine.finalizeTaskCompletion(context.Background(), task); err == nil {
		t.Fatalf("stale engine finalized task: %+v", ev)
	}
	engine.handlePlannerMet(context.Background(), task, "stale model claim")

	pt, err := m.pg.GetTask(taskID)
	if err != nil || pt == nil {
		t.Fatalf("get task: %+v %v", pt, err)
	}
	if pt.Status == "done" || pt.CompletionID != "" || pt.Status == "awaiting_acknowledgement" {
		t.Fatalf("stale engine map token settled task: status=%q completion_id=%q", pt.Status, pt.CompletionID)
	}
	if manifest, _ := m.pg.GetCompletionManifest(taskID); manifest != nil {
		t.Fatalf("stale engine created manifest: %+v", manifest)
	}
}

func TestOperatorReevaluateRespectsCoverageRequirement(t *testing.T) {
	m, engine, task := newCompletionTestTask(t, "coverage-required-reevaluate")
	taskID := taskIntID(t, task)
	if ok, err := m.pg.SetTaskProofContract(taskID, db.TaskModeProof, 3); err != nil || !ok {
		t.Fatalf("set proof contract: %v %v", ok, err)
	}
	if err := m.pg.SetCoverageRequired(taskID, true); err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("coverage-reeval-%d.example.com", time.Now().UnixNano())
	assetID, err := m.pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://" + domain, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.Exec(`DELETE FROM assets WHERE domain=$1`, domain)
	if err := m.pg.Assets().AddAutoScope(taskID, "service", domain, "https://"+domain, ""); err != nil {
		t.Fatal(err)
	}
	approveGoalAchieved(t, m, task, "complete scoped testing")
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "produce proof report"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	dl, sha, _ := declareCompletionTestDeliverable(t, m, task, intentID, "deliverables/report.md", []byte("proof report\n"))
	if ok, err := m.pg.VerifyDeliverable(taskID, dl.ID, "operator", sha); err != nil || !ok {
		t.Fatalf("verify deliverable: %v %v", ok, err)
	}

	if err := engine.ReevaluateCompletion(context.Background(), taskID); err != nil {
		t.Fatal(err)
	}
	pt, _ := m.pg.GetTask(taskID)
	if pt.Status == "done" || pt.CompletionID != "" {
		t.Fatalf("coverage-required task finalized before coverage complete: %+v", pt)
	}
	if manifest, _ := m.pg.GetCompletionManifest(taskID); manifest != nil {
		t.Fatalf("coverage-required task created manifest before coverage complete: %+v", manifest)
	}

	if _, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary":    "Tested auth, authz, injection, xss, ssrf, file, logic, and exposure; no issues found.",
		"detail":     "verified all applicable domains with observed negative results",
		"confidence": "observed",
		"domains":    []string{"auth", "authz", "injection", "xss", "ssrf", "file", "logic", "exposure"},
	}, 5, "confirmed", "test", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	if err := engine.ReevaluateCompletion(context.Background(), taskID); err != nil {
		t.Fatal(err)
	}
	pt, _ = m.pg.GetTask(taskID)
	if pt.Status != "done" || pt.CompletionID == "" {
		t.Fatalf("coverage-complete task did not finalize: %+v", pt)
	}
	manifest, err := m.pg.GetCompletionManifest(taskID)
	if err != nil || manifest == nil || len(manifest.Files) != 1 {
		t.Fatalf("manifest after coverage completion = %+v err=%v", manifest, err)
	}
}

func TestProofContractCreateAndUpdateHandlers(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	engine := NewEngine(m)
	s := &Server{m: m, engine: engine, ctx: ctx}

	for _, body := range []string{
		`{"description":"proof zero","goal":"verify proof contract","task_mode":"proof"}`,
		`{"description":"proof zero","goal":"verify proof contract","task_mode":"proof","max_planner_rounds":0}`,
		`{"description":"proof neg","goal":"verify proof contract","task_mode":"proof","max_planner_rounds":-1}`,
	} {
		rec := httptest.NewRecorder()
		s.createTask(rec, httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("create with invalid proof contract = %d (%s), want 400", rec.Code, rec.Body.String())
		}
	}

	rec := httptest.NewRecorder()
	s.createTask(rec, httptest.NewRequest(http.MethodPost, "/api/tasks",
		strings.NewReader(`{"name":"proof ok","description":"proof task desc","goal":"verify proof contract","task_mode":"proof","max_planner_rounds":2}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create valid proof contract = %d (%s), want 201", rec.Code, rec.Body.String())
	}
	var created struct {
		ID               string `json:"id"`
		TaskMode         string `json:"task_mode"`
		MaxPlannerRounds int    `json:"max_planner_rounds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	createdID, err := strconv.ParseInt(created.ID, 10, 64)
	if err != nil || createdID <= 0 {
		t.Fatalf("created task id %q err=%v", created.ID, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !engine.Started(created.ID) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(func() {
		engine.StopTask(created.ID)
		_ = m.DeleteTask(created.ID)
	})
	pt, err := m.pg.GetTask(createdID)
	if err != nil || pt == nil || pt.TaskMode != db.TaskModeProof || pt.MaxPlannerRounds != 2 {
		t.Fatalf("persisted created proof contract = %+v err=%v", pt, err)
	}

	updateTask, err := m.CreateTask("update proof", "update proof", "verify update", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(updateTask.ID)
	patch := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPatch, "/api/tasks/"+updateTask.ID, strings.NewReader(body))
		req.SetPathValue("id", updateTask.ID)
		rec := httptest.NewRecorder()
		s.editTask(rec, req)
		return rec
	}
	if r := patch(`{"description":"update proof","task_mode":"proof"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("update proof without rounds = %d (%s), want 400", r.Code, r.Body.String())
	}
	if r := patch(`{"description":"update proof","task_mode":"proof","max_planner_rounds":0}`); r.Code != http.StatusBadRequest {
		t.Fatalf("update proof with zero rounds = %d (%s), want 400", r.Code, r.Body.String())
	}
	if r := patch(`{"description":"update proof","task_mode":"proof","max_planner_rounds":2}`); r.Code != http.StatusOK {
		t.Fatalf("update valid proof contract = %d (%s), want 200", r.Code, r.Body.String())
	}
	updateID := taskIntID(t, updateTask)
	pt, _ = m.pg.GetTask(updateID)
	if pt.TaskMode != db.TaskModeProof || pt.MaxPlannerRounds != 2 {
		t.Fatalf("persisted updated proof contract = %+v", pt)
	}
	if r := patch(`{"description":"update proof","max_planner_rounds":0}`); r.Code != http.StatusBadRequest {
		t.Fatalf("update existing proof to zero rounds = %d (%s), want 400", r.Code, r.Body.String())
	}
	pt, _ = m.pg.GetTask(updateID)
	if pt.TaskMode != db.TaskModeProof || pt.MaxPlannerRounds != 2 {
		t.Fatalf("rejected update mutated proof contract = %+v", pt)
	}
}

func TestEditTaskProofRejectionLeavesOrdinaryFieldsUntouched(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx}

	task, err := m.CreateTask("orig-name", "orig-description", "orig-goal", "orig-egress", nil, 120)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID)
	taskID := taskIntID(t, task)

	if ok, err := m.SetTaskProofContract(task.ID, db.TaskModeProof, 3); err != nil || !ok {
		t.Fatalf("set proof contract: %v %v", ok, err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET started_at=now() WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		allowed, used, limit, err := m.pg.ReservePlannerRound(taskID)
		if err != nil || !allowed || used != i+1 || limit != 3 {
			t.Fatalf("reserve planner round %d = allowed:%v used:%d limit:%d err:%v", i+1, allowed, used, limit, err)
		}
	}

	patch := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPatch, "/api/tasks/"+task.ID, strings.NewReader(body))
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		s.editTask(rec, req)
		return rec
	}
	assertOrdinaryUnchanged := func(label string) {
		t.Helper()
		got, err := m.pg.GetTask(taskID)
		if err != nil || got == nil {
			t.Fatalf("%s: get task = %+v err=%v", label, got, err)
		}
		if got.Name != "orig-name" || got.Description != "orig-description" || got.Goal != "orig-goal" ||
			got.Egress != "orig-egress" || got.TimeoutSeconds != 120 {
			t.Fatalf("%s: ordinary fields mutated: name=%q description=%q goal=%q egress=%q timeout=%d",
				label, got.Name, got.Description, got.Goal, got.Egress, got.TimeoutSeconds)
		}
		if got.TaskMode != db.TaskModeProof || got.MaxPlannerRounds != 3 || got.PlannerRoundsUsed != 2 {
			t.Fatalf("%s: proof contract mutated: mode=%q max=%d used=%d",
				label, got.TaskMode, got.MaxPlannerRounds, got.PlannerRoundsUsed)
		}
		if h, ok := m.Task(task.ID); ok && (h.Name != "orig-name" || h.Description != "orig-description" ||
			h.Goal != "orig-goal" || h.Egress != "orig-egress" || h.TimeoutSeconds != 120) {
			t.Fatalf("%s: live handle ordinary fields mutated: %+v", label, h)
		}
	}

	if r := patch(`{"name":"new-name","description":"new-description","goal":"new-goal","egress":"new-egress","timeout_seconds":999,"task_mode":"pentest"}`); r.Code != http.StatusConflict {
		t.Fatalf("downgrade started proof task = %d (%s), want 409", r.Code, r.Body.String())
	}
	assertOrdinaryUnchanged("mode downgrade")

	if r := patch(`{"name":"new-name","description":"new-description","goal":"new-goal","egress":"new-egress","timeout_seconds":999,"task_mode":"proof","max_planner_rounds":1}`); r.Code != http.StatusConflict {
		t.Fatalf("reduce proof budget below used = %d (%s), want 409", r.Code, r.Body.String())
	}
	assertOrdinaryUnchanged("budget reduction")

	if r := patch(`{"name":"new-name","description":"new-description","goal":"new-goal","egress":"new-egress","timeout_seconds":999,"task_mode":"proof","max_planner_rounds":5}`); r.Code != http.StatusOK {
		t.Fatalf("valid proof increase with ordinary edits = %d (%s), want 200", r.Code, r.Body.String())
	}
	got, err := m.pg.GetTask(taskID)
	if err != nil || got == nil {
		t.Fatalf("get task after valid increase = %+v err=%v", got, err)
	}
	if got.Name != "new-name" || got.Description != "new-description" || got.Goal != "new-goal" ||
		got.Egress != "new-egress" || got.TimeoutSeconds != 999 {
		t.Fatalf("valid increase did not apply ordinary fields: name=%q description=%q goal=%q egress=%q timeout=%d",
			got.Name, got.Description, got.Goal, got.Egress, got.TimeoutSeconds)
	}
	if got.TaskMode != db.TaskModeProof || got.MaxPlannerRounds != 5 {
		t.Fatalf("valid increase proof contract = mode:%q max:%d, want proof/5", got.TaskMode, got.MaxPlannerRounds)
	}
	if h, ok := m.Task(task.ID); !ok || h.Name != "new-name" || h.Description != "new-description" || h.Goal != "new-goal" || h.Egress != "new-egress" || h.TimeoutSeconds != 999 || h.TaskMode != db.TaskModeProof || h.MaxPlannerRounds != 5 {
		t.Fatalf("valid increase live handle = %+v ok=%v", h, ok)
	}
}

func TestConcurrentStartTaskExecutionKeepsDBAndMapTokenConsistent(t *testing.T) {
	m, task := durableTestManager(t)
	engine := NewEngine(m)
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	// Use an unregistered handle so this test exercises token installation
	// without racing the manager's live-handle mirror updates.
	handle := &Task{ID: task.ID, Store: task.Store, Status: "created"}
	for iter := 0; iter < 5; iter++ {
		const callers = 12
		start := make(chan struct{})
		tokens := make(chan string, callers)
		var wg sync.WaitGroup
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				tokens <- engine.startTaskExecution(handle)
			}()
		}
		close(start)
		wg.Wait()
		close(tokens)
		seen := map[string]bool{}
		for tok := range tokens {
			if tok == "" {
				t.Fatalf("iteration %d: startTaskExecution returned empty token", iter)
			}
			if seen[tok] {
				t.Fatalf("iteration %d: duplicate token %q", iter, tok)
			}
			seen[tok] = true
		}
		mapToken := engine.taskToken(task.ID)
		pt, err := m.pg.GetTask(taskID)
		if err != nil || pt == nil {
			t.Fatalf("iteration %d: get task: %+v %v", iter, pt, err)
		}
		if mapToken == "" || pt.RunToken != mapToken {
			t.Fatalf("iteration %d: map token %q != DB token %q", iter, mapToken, pt.RunToken)
		}
		if !seen[mapToken] {
			t.Fatalf("iteration %d: final map token %q was not returned by a start", iter, mapToken)
		}
	}
}

func TestSameRelativePathTwoIntentsProducesTwoSnapshotManifestRows(t *testing.T) {
	m, engine, task := newCompletionTestTask(t, "same-path-two-intents")
	taskID := taskIntID(t, task)
	if ok, err := m.pg.SetTaskProofContract(taskID, db.TaskModeProof, 3); err != nil || !ok {
		t.Fatalf("set proof contract: %v %v", ok, err)
	}
	approveGoalAchieved(t, m, task, "deliver both reports")
	intent1, err := task.Store.AddIntent(map[string]any{"summary": "first report"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intent2, err := task.Store.AddIntent(map[string]any{"summary": "second report"}, 4, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	dl1, snap1 := declareCompletionTestSnapshotDeliverable(t, m, task, intent1, "deliverables/report.md", []byte("first intent report\n"))
	dl2, snap2 := declareCompletionTestSnapshotDeliverable(t, m, task, intent2, "deliverables/report.md", []byte("second intent report with distinct bytes\n"))
	for _, dl := range []*db.Deliverable{dl1, dl2} {
		if ok, err := m.pg.VerifyDeliverable(taskID, dl.ID, "operator", dl.SHA256); err != nil || !ok {
			t.Fatalf("verify deliverable %d: %v %v", dl.ID, ok, err)
		}
	}
	ev, err := engine.finalizeTaskCompletion(context.Background(), task)
	if err != nil || !ev.Finalized {
		t.Fatalf("finalize = %+v err=%v", ev, err)
	}
	manifest, err := m.pg.GetCompletionManifest(taskID)
	if err != nil || manifest == nil || len(manifest.Files) != 2 {
		t.Fatalf("manifest = %+v err=%v", manifest, err)
	}
	byIntent := map[int64]db.CompletionFile{}
	for _, f := range manifest.Files {
		if f.SourcePath != "deliverables/report.md" || f.VerificationStatus != db.DeliverableVerified {
			t.Fatalf("manifest file = %+v", f)
		}
		byIntent[f.ProducingIntentID] = f
	}
	f1, ok1 := byIntent[intent1]
	f2, ok2 := byIntent[intent2]
	if !ok1 || !ok2 {
		t.Fatalf("manifest intents = %+v, want both %d and %d", byIntent, intent1, intent2)
	}
	if f1.StoredPath == f2.StoredPath || f1.SHA256 == f2.SHA256 || f1.SHA256 != snap1.SHA256 || f2.SHA256 != snap2.SHA256 {
		t.Fatalf("manifest snapshots not distinct/correct: %+v vs %+v", f1, f2)
	}
	snapDir := deliverableSnapshotDir(m.dir, taskID)
	for _, f := range manifest.Files {
		if err := delivery.Verify(delivery.Snapshot{SourcePath: f.SourcePath, StoredPath: f.StoredPath, Size: f.Size, SHA256: f.SHA256}, snapDir); err != nil {
			t.Fatalf("manifest snapshot verify for intent %d: %v", f.ProducingIntentID, err)
		}
	}
}

func TestSnapshotFinalizationSurvivesDeletedAndChangedSource(t *testing.T) {
	setup := func(t *testing.T, name string, data []byte) (*Manager, *Engine, *Task, *db.Deliverable, delivery.Snapshot, string) {
		t.Helper()
		m, engine, task := newCompletionTestTask(t, name)
		taskID := taskIntID(t, task)
		if ok, err := m.pg.SetTaskProofContract(taskID, db.TaskModeProof, 3); err != nil || !ok {
			t.Fatalf("set proof contract: %v %v", ok, err)
		}
		approveGoalAchieved(t, m, task, "deliver report")
		intentID, err := task.Store.AddIntent(map[string]any{"summary": "produce report"}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		dl, snap := declareCompletionTestSnapshotDeliverable(t, m, task, intentID, "deliverables/report.md", data)
		if ok, err := m.pg.VerifyDeliverable(taskID, dl.ID, "operator", dl.SHA256); err != nil || !ok {
			t.Fatalf("verify deliverable: %v %v", ok, err)
		}
		source := filepath.Join(agent.RunDir(m.dir, taskID, intentID), "deliverables", "report.md")
		return m, engine, task, dl, snap, source
	}

	t.Run("source deleted", func(t *testing.T) {
		m, engine, task, _, snap, source := setup(t, "snapshot-source-deleted", []byte("immutable deleted-source report\n"))
		if err := os.Remove(source); err != nil {
			t.Fatal(err)
		}
		ev, err := engine.finalizeTaskCompletion(context.Background(), task)
		if err != nil || !ev.Finalized {
			t.Fatalf("finalize after source delete = %+v err=%v", ev, err)
		}
		manifest, err := m.pg.GetCompletionManifest(taskIntID(t, task))
		if err != nil || manifest == nil || len(manifest.Files) != 1 {
			t.Fatalf("manifest = %+v err=%v", manifest, err)
		}
		f := manifest.Files[0]
		if f.StoredPath != snap.StoredPath || f.SHA256 != snap.SHA256 || f.Size != snap.Size {
			t.Fatalf("manifest file %+v does not use declaration snapshot %+v", f, snap)
		}
		if err := delivery.Verify(delivery.Snapshot{SourcePath: f.SourcePath, StoredPath: f.StoredPath, Size: f.Size, SHA256: f.SHA256}, deliverableSnapshotDir(m.dir, taskIntID(t, task))); err != nil {
			t.Fatalf("snapshot verify: %v", err)
		}
	})

	t.Run("source changed after verification", func(t *testing.T) {
		m, engine, task, _, snap, source := setup(t, "snapshot-source-changed", []byte("original immutable report\n"))
		if err := os.WriteFile(source, []byte("changed source contents after verification\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		ev, err := engine.finalizeTaskCompletion(context.Background(), task)
		if err != nil || !ev.Finalized {
			t.Fatalf("finalize with changed source = %+v err=%v", ev, err)
		}
		manifest, err := m.pg.GetCompletionManifest(taskIntID(t, task))
		if err != nil || manifest == nil || len(manifest.Files) != 1 {
			t.Fatalf("manifest = %+v err=%v", manifest, err)
		}
		f := manifest.Files[0]
		if f.StoredPath != snap.StoredPath || f.SHA256 != snap.SHA256 || f.Size != snap.Size {
			t.Fatalf("manifest file %+v does not use declaration snapshot %+v", f, snap)
		}
	})

	t.Run("tampered snapshot fails", func(t *testing.T) {
		m, engine, task, dl, _, _ := setup(t, "snapshot-tampered", []byte("original report to tamper\n"))
		snapPath := filepath.Join(deliverableSnapshotDir(m.dir, taskIntID(t, task)), filepath.FromSlash(dl.SnapshotStoredPath))
		if err := os.Chmod(snapPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(snapPath, []byte("tampered snapshot bytes\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		ev, err := engine.finalizeTaskCompletion(context.Background(), task)
		if err == nil {
			t.Fatalf("tampered snapshot finalized: %+v", ev)
		}
		pt, _ := m.pg.GetTask(taskIntID(t, task))
		if pt.Status == "done" || pt.CompletionID != "" {
			t.Fatalf("tampered snapshot completed task: %+v", pt)
		}
		if manifest, _ := m.pg.GetCompletionManifest(taskIntID(t, task)); manifest != nil {
			t.Fatalf("tampered snapshot created manifest: %+v", manifest)
		}
	})
}

func TestUnverifiedRejectedLegacyMissingSourceDoesNotBrickNonProofCompletion(t *testing.T) {
	m, engine, task := newCompletionTestTask(t, "legacy-missing-nonproof")
	taskID := taskIntID(t, task)
	approveGoalAchieved(t, m, task, "deliver optional artifacts")
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "produce optional artifacts"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.DeclareDeliverable(taskID, intentID, "optional/missing.txt", "worker", 4, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	rejected, err := m.pg.DeclareDeliverable(taskID, intentID, "optional/rejected.txt", "worker", 5, strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := m.pg.VerifyDeliverable(taskID, rejected.ID, "operator", strings.Repeat("c", 64)); err != nil || ok {
		t.Fatalf("reject deliverable = %v %v; want false, nil", ok, err)
	}
	ev, err := engine.finalizeTaskCompletion(context.Background(), task)
	if err != nil || !ev.Finalized {
		t.Fatalf("non-proof finalize with missing legacy optional sources = %+v err=%v", ev, err)
	}
	pt, _ := m.pg.GetTask(taskID)
	if pt.Status != "done" || pt.CompletionID == "" {
		t.Fatalf("task after finalize = %+v", pt)
	}
	manifest, err := m.pg.GetCompletionManifest(taskID)
	if err != nil || manifest == nil {
		t.Fatalf("manifest = %+v err=%v", manifest, err)
	}
	if len(manifest.Files) != 0 {
		t.Fatalf("missing optional legacy declarations produced manifest rows: %+v", manifest.Files)
	}
}

func TestCompletionAPIDeleteDeliverable(t *testing.T) {
	m, engine, task := newCompletionTestTask(t, "api-delete-deliverable")
	taskID := taskIntID(t, task)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "produce deletable artifact"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	dl, _, _ := declareCompletionTestDeliverable(t, m, task, intentID, "deliverables/delete-me.md", []byte("delete me\n"))
	var notified []int64
	server := &Server{m: m, engine: engine, ctx: context.Background()}
	server.SetCompletionChangeNotifier(func(id int64) { notified = append(notified, id) })
	mux := http.NewServeMux()
	server.RegisterCompletionAPI(mux, func(*http.Request) (string, bool) { return "operator", true })
	path := "/api/tasks/" + task.ID + "/deliverables/" + strconv.FormatInt(dl.ID, 10)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete deliverable = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if len(notified) != 1 || notified[0] != taskID {
		t.Fatalf("completion notifications = %v, want [%d]", notified, taskID)
	}
	list, err := m.pg.ListDeliverables(taskID)
	if err != nil || len(list) != 0 {
		t.Fatalf("deliverables after delete = %+v err=%v", list, err)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, path, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("repeat delete deliverable = %d (%s), want 404", rec.Code, rec.Body.String())
	}

	// Delete after a completion manifest exists is a conflict.
	m2, engine2, task2 := newCompletionTestTask(t, "api-delete-after-completion")
	approveGoalAchieved(t, m2, task2, "finish before delete")
	intent2, err := task2.Store.AddIntent(map[string]any{"summary": "produce artifact"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	dl2, _, _ := declareCompletionTestDeliverable(t, m2, task2, intent2, "deliverables/keep.md", []byte("keep\n"))
	if ev, err := engine2.finalizeTaskCompletion(context.Background(), task2); err != nil || !ev.Finalized {
		t.Fatalf("finalize task2 = %+v err=%v", ev, err)
	}
	server2 := &Server{m: m2, engine: engine2, ctx: context.Background()}
	server2.SetCompletionChangeNotifier(func(int64) {})
	mux2 := http.NewServeMux()
	server2.RegisterCompletionAPI(mux2, func(*http.Request) (string, bool) { return "operator", true })
	path2 := "/api/tasks/" + task2.ID + "/deliverables/" + strconv.FormatInt(dl2.ID, 10)
	rec = httptest.NewRecorder()
	mux2.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, path2, nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("delete after completion = %d (%s), want 409", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "already") {
		t.Fatalf("delete after completion body = %s", rec.Body.String())
	}
}
