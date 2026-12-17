package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"antifox/db"
	"antifox/engine/llm"
)

type digestTestProvider struct {
	mu        sync.Mutex
	requests  []llm.CompletionRequest
	completed chan struct{}
}

func (p *digestTestProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *digestTestProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.requests = append(p.requests, req)
	p.mu.Unlock()
	if p.completed != nil {
		select {
		case p.completed <- struct{}{}:
		default:
		}
	}
	return llm.Message{Content: []llm.ContentBlock{llm.TextBlock("Cold branch settled; distinct observed and inferred conclusions remain available from their source ids.")}}, "stop", llm.Usage{}, nil
}

func (p *digestTestProvider) requestCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.requests)
}

func waitForDigest(t *testing.T, store *db.ExplorationStore, compactor *Compactor) *db.Node {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		active, err := store.ActiveDigests()
		if err != nil {
			t.Fatal(err)
		}
		compactor.mu.Lock()
		running := compactor.running[store.ID()]
		compactor.mu.Unlock()
		if len(active) == 1 && !running {
			return active[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("background compaction did not commit one digest")
	return nil
}

func TestColdDigestHundredsOfFactsExpandWithoutOverviewGrowth(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	expID, err := d.CreateExploration("cold digest integration", "retain all canonical evidence")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)

	intentID, err := store.AddIntent(map[string]any{"summary": "settled broad enumeration branch"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	const factCount = 240
	factIDs := make([]int64, 0, factCount)
	for i := 0; i < factCount; i++ {
		factID, err := store.AddNode(db.KindFact, map[string]any{
			"summary":    fmt.Sprintf("enumeration conclusion %03d", i),
			"confidence": map[bool]string{true: "observed", false: "inferred"}[i%2 == 0],
			"evidence":   fmt.Sprintf("canonical-evidence-%03d", i),
		}, 5, "confirmed", "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Link(intentID, db.RelYields, factID); err != nil {
			t.Fatal(err)
		}
		factIDs = append(factIDs, factID)
	}
	if err := store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}

	provider := &digestTestProvider{completed: make(chan struct{}, 1)}
	compactor := NewCompactor(provider, "test-model")
	compactor.params.R = 0
	compactor.cooldown = 0
	ctx, cancel := context.WithCancel(context.Background())
	compactor.OnPlannerRound(ctx, store)
	cancel() // a finished/cancelled planner round must not cancel background work
	digest := waitForDigest(t, store, compactor)
	if provider.requestCount() != 1 {
		t.Fatalf("digest model calls = %d, want 1", provider.requestCount())
	}
	if round, err := store.RoundNo(); err != nil || round != 1 {
		t.Fatalf("durable planner round = %d, err=%v", round, err)
	}

	tools := NewToolSet(store, "planner")
	overview := tools.graphOverviewData()
	if got := overview["facts"]; got != factCount {
		t.Fatalf("overview fact total = %#v, want %d", got, factCount)
	}
	recentFacts := overview["recent_facts"].([]map[string]any)
	if len(recentFacts) != 0 {
		t.Fatalf("cold facts should be folded from recent_facts, got %d", len(recentFacts))
	}
	recentDone := overview["recent_done_intents"].([]map[string]any)
	if len(recentDone) != 0 {
		t.Fatalf("cold settled intent should be folded, got %d", len(recentDone))
	}
	digests := overview["cold_digests"].([]map[string]any)
	if len(digests) != 1 || digests[0]["member_count"] != factCount+1 {
		t.Fatalf("bounded cold digest view = %#v", digests)
	}
	overviewJSON, err := json.Marshal(overview)
	if err != nil {
		t.Fatal(err)
	}
	if len(overviewJSON) > 10000 {
		t.Fatalf("default overview grew unexpectedly to %d bytes", len(overviewJSON))
	}

	result, err := tools.expandDigest().Call(context.Background(), []byte(fmt.Sprintf(`{"id":%d,"page_size":500}`, digest.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	var expanded struct {
		ID          int64 `json:"id"`
		MemberCount int   `json:"member_count"`
		Members     []struct {
			ID         int64  `json:"id"`
			Kind       string `json:"kind"`
			Summary    string `json:"summary"`
			State      string `json:"state"`
			Confidence string `json:"confidence"`
			FromIntent int64  `json:"from_intent"`
		} `json:"members"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &expanded); err != nil {
		t.Fatalf("decode expansion: %v; raw=%s", err, result.Flatten())
	}
	if expanded.ID != digest.ID || expanded.MemberCount != factCount+1 || len(expanded.Members) != factCount+1 {
		t.Fatalf("expansion did not restore all members: id=%d count=%d len=%d", expanded.ID, expanded.MemberCount, len(expanded.Members))
	}
	seenFacts := map[int64]bool{}
	for _, member := range expanded.Members {
		if member.Kind == db.KindFact {
			seenFacts[member.ID] = true
			if member.FromIntent != intentID {
				t.Fatalf("fact %d lost producing-intent lineage: %+v", member.ID, member)
			}
		}
	}
	for _, id := range factIDs {
		if !seenFacts[id] {
			t.Fatalf("real fact %d missing from expansion", id)
		}
	}

	// Canonical evidence is unchanged and remains independently addressable.
	for _, index := range []int{0, factCount - 1} {
		node, err := store.GetNode(factIDs[index])
		if err != nil || node == nil {
			t.Fatalf("canonical fact %d unavailable: %v", factIDs[index], err)
		}
		wantEvidence := fmt.Sprintf("canonical-evidence-%03d", index)
		if !strings.Contains(string(node.Payload), wantEvidence) {
			t.Fatalf("fact %d evidence changed: %s", factIDs[index], node.Payload)
		}
		detail, err := tools.nodeDetail().Call(context.Background(), []byte(fmt.Sprintf(`{"id":%d}`, factIDs[index])), nil)
		if err != nil || !strings.Contains(detail.Flatten(), wantEvidence) {
			t.Fatalf("node_detail lost evidence for %d: %s err=%v", factIDs[index], detail.Flatten(), err)
		}
	}

	// A folded real fact is still valid proof; a derived digest is not evidence.
	goalID, err := store.AddGoal(map[string]any{"text": "canonical folded evidence remains usable"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": factIDs[0], "reason": "real folded member proves the goal"})
	proofResult, err := tools.proveGoal().Call(context.Background(), proof, nil)
	if err != nil || strings.Contains(proofResult.Flatten(), "must identify") {
		t.Fatalf("folded real fact could not prove goal: %s err=%v", proofResult.Flatten(), err)
	}
	secondGoal, err := store.AddGoal(map[string]any{"text": "digest cannot substitute for evidence"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	digestProof, _ := json.Marshal(map[string]any{"goal_id": secondGoal, "evidence_id": digest.ID, "reason": "must be rejected"})
	rejected, err := tools.proveGoal().Call(context.Background(), digestProof, nil)
	if err != nil || !strings.Contains(rejected.Flatten(), "must identify a real fact or finding") {
		t.Fatalf("digest was accepted as canonical proof: %s err=%v", rejected.Flatten(), err)
	}

	// Deriving live work from a folded fact revives it and its upstream intent at
	// render time without deleting the digest or any of its other members.
	revivedIntent, err := tools.addOneIntent(intentItem{
		Summary:   "follow up the revived cold conclusion",
		ParentIDs: []json.RawMessage{json.RawMessage(fmt.Sprintf("%d", factIDs[0]))},
	})
	if err != nil {
		t.Fatal(err)
	}
	revivedOverview := NewToolSet(store, "planner").graphOverviewData()
	foundRevivedFact := false
	for _, fact := range revivedOverview["recent_facts"].([]map[string]any) {
		if fact["id"] == factIDs[0] {
			foundRevivedFact = true
		}
	}
	if !foundRevivedFact {
		t.Fatal("covered fact did not reappear after becoming an ancestor of live intent")
	}
	foundRevivedParent := false
	for _, intent := range revivedOverview["recent_done_intents"].([]map[string]any) {
		if intent["id"] == intentID {
			foundRevivedParent = true
		}
	}
	if !foundRevivedParent {
		t.Fatal("covered upstream intent did not reappear after branch revival")
	}
	if live, err := store.GetNode(revivedIntent); err != nil || live == nil || live.State != "open" {
		t.Fatalf("reviving intent was not persisted: %+v err=%v", live, err)
	}

	// A separate store handle sees the same durable digest and membership.
	reopened := testDB(t)
	defer reopened.Close()
	reopenedStore := reopened.Exploration(expID)
	active, err := reopenedStore.ActiveDigests()
	if err != nil || len(active) != 1 || active[0].ID != digest.ID {
		t.Fatalf("digest did not persist across store handles: %+v err=%v", active, err)
	}
}

func TestCompactorMajorReusesUnchangedBodyAndPreservesSupersededExpansion(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	expID, err := d.CreateExploration("digest major reuse", "reuse unchanged summaries")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	intentID, err := store.AddIntent(map[string]any{"summary": "settled cache branch"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	var factID int64
	for _, summary := range []string{"first cached conclusion", "second cached conclusion"} {
		factID, err = store.AddNode(db.KindFact, map[string]any{"summary": summary, "evidence": "unchanged canonical evidence"}, 5, "confirmed", "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Link(intentID, db.RelYields, factID); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	provider := &digestTestProvider{}
	compactor := NewCompactor(provider, "test-model")
	compactor.params.R = 0
	compactor.majorThreshold = 1
	if _, _, err := compactor.maintain(store); err != nil {
		t.Fatal(err)
	}
	compactor.minor(context.Background(), store) // its automatic major pass must reuse the new body
	active, err := store.ActiveDigests()
	if err != nil || len(active) != 1 || provider.requestCount() != 1 {
		t.Fatalf("unchanged major pass regenerated the body: active=%d calls=%d err=%v", len(active), provider.requestCount(), err)
	}
	firstID := active[0].ID
	compactor.major(context.Background(), store)
	active, _ = store.ActiveDigests()
	if len(active) != 1 || active[0].ID != firstID || provider.requestCount() != 1 {
		t.Fatalf("explicit unchanged major pass did not reuse digest: active=%+v calls=%d", active, provider.requestCount())
	}

	if err := store.SetNodeState(factID, "dismissed"); err != nil {
		t.Fatal(err)
	}
	compactor.major(context.Background(), store)
	active, err = store.ActiveDigests()
	if err != nil || len(active) != 1 || active[0].ID == firstID || provider.requestCount() != 2 {
		t.Fatalf("changed source did not produce one replacement digest: active=%+v calls=%d err=%v", active, provider.requestCount(), err)
	}
	if _, generation := digestSigGen(active[0]); generation != 2 {
		t.Fatalf("replacement generation = %d, want 2", generation)
	}
	old, err := store.GetNode(firstID)
	if err != nil || old == nil || old.State != db.StateDigestSuperseded {
		t.Fatalf("old derived digest was not retained as superseded: %+v err=%v", old, err)
	}
	result, err := NewToolSet(store, "planner").expandDigest().Call(context.Background(), []byte(fmt.Sprintf(`{"id":%d,"page_size":500}`, firstID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	var expanded struct {
		State   string `json:"state"`
		Members []any  `json:"members"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &expanded); err != nil {
		t.Fatal(err)
	}
	if expanded.State != db.StateDigestSuperseded || len(expanded.Members) != 3 {
		t.Fatalf("superseded digest lost its restorable membership: %s", result.Flatten())
	}
	canonical, _ := store.GetNode(factID)
	if canonical == nil || !strings.Contains(string(canonical.Payload), "unchanged canonical evidence") {
		t.Fatal("major recompaction changed canonical evidence")
	}
}

func TestColdDigestCoverageStillReadsCanonicalFacts(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("cold digest coverage", "cold digest coverage", "retain coverage", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Companies())
	inserted := callInsertAssets(t, tools, map[string]any{
		"assets": []any{map[string]any{"type": "service", "url": "https://cold-digest-coverage.example.com"}},
	})
	defer d.Exec(`DELETE FROM assets WHERE domain='cold-digest-coverage.example.com'`)
	results := inserted["results"].([]any)
	assetID := int64(results[0].(map[string]any)["id"].(float64))

	intentID, err := store.AddIntent(map[string]any{"summary": "settled coverage branch"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	for i, summary := range []string{
		"SQL injection was tested and no injection was found",
		"the second settled conclusion keeps the component foldable",
	} {
		anchors := []int64(nil)
		if i == 0 {
			anchors = []int64{assetID}
		}
		factID, err := store.AddNode(db.KindFact, map[string]any{"summary": summary}, 5, "confirmed", "test", anchors)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Link(intentID, db.RelYields, factID); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	before, err := d.Assets().TaskClassCoverage(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}

	compactor := NewCompactor(&digestTestProvider{}, "test-model")
	compactor.params.R = 0
	if _, _, err := compactor.maintain(store); err != nil {
		t.Fatal(err)
	}
	compactor.minor(context.Background(), store)
	active, err := store.ActiveDigests()
	if err != nil || len(active) != 1 {
		t.Fatalf("coverage fixture was not folded: active=%d err=%v", len(active), err)
	}

	overview := tools.graphOverviewData()
	coverage := overview["coverage"].(*db.Coverage)
	if !reflect.DeepEqual(before, coverage.ClassGaps) {
		t.Fatalf("folding changed canonical class coverage:\nbefore=%+v\nafter=%+v", before, coverage.ClassGaps)
	}
	if len(coverage.ClassGaps.Assets) != 1 {
		t.Fatalf("coverage asset ledger missing: %+v", coverage.ClassGaps)
	}
	for _, missing := range coverage.ClassGaps.Assets[0].Missing {
		if missing == "injection" {
			t.Fatal("folded fact no longer counts as injection coverage")
		}
	}
}
