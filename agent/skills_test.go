package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"antifox/db"
)

func TestWorkerInstructionsDirectRelevantSkillInvocation(t *testing.T) {
	t.Cleanup(func() { PromptOverride = nil })

	// Simulate an installation whose DB-seeded worker prompt predates the
	// code-owned skill guidance. The guidance must still reach the worker.
	PromptOverride = func(string) (string, bool) { return "LEGACY WORKER BODY", true }
	got := workerSystem("", "/data/i1")
	for _, want := range []string{
		"Skill tool",
		"available-skills listing",
		"every skill",
		"before substantive work",
		"new problem domain",
		"Planner-recommended skills",
		"still select every other clearly relevant skill",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("worker instructions missing %q:\n%s", want, got)
		}
	}

	// The current built-in body carries the same guidance; workerSystem must not
	// duplicate it for fresh installs.
	PromptOverride = nil
	fresh := workerSystem("", "/data/i1")
	if n := strings.Count(fresh, workerSkillGuidanceMarker); n != 1 {
		t.Fatalf("skill guidance marker appears %d times, want 1", n)
	}
}

func TestPlannerInstructionsDirectSkillUseAndRecommendation(t *testing.T) {
	t.Cleanup(func() { PromptOverride = nil })
	PromptOverride = func(string) (string, bool) { return "LEGACY PLANNER BODY", true }
	got := plannerSystem("goal", "/data")
	for _, want := range []string{
		"Skill tool",
		"invoke every skill",
		"session-local",
		"add_intent",
		"skills array",
		"responsible for selecting skills",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("planner instructions missing %q:\n%s", want, got)
		}
	}

	PromptOverride = nil
	if n := strings.Count(plannerSystem("goal", "/data"), plannerSkillGuidanceMarker); n != 1 {
		t.Fatalf("planner skill guidance marker appears %d times, want 1", n)
	}
}

func TestPlannerSkillRecommendationsReachWorkerWithoutReplacingSelection(t *testing.T) {
	it := intentItem{
		Summary:   "Review the API authorization boundary",
		Skills:    []string{"secure-code-review", "idor-testing", "secure-code-review", " "},
		AssetIDs:  []json.RawMessage{json.RawMessage(`7`)},
		ParentIDs: nil,
	}
	payload := intentPayload(it, []int64{7})
	if payload["summary"] != it.Summary {
		t.Fatalf("summary missing from payload: %#v", payload)
	}
	skills, ok := payload["skills"].([]string)
	if !ok || strings.Join(skills, ",") != "secure-code-review,idor-testing" {
		t.Fatalf("payload skills = %#v", payload["skills"])
	}

	// The payload carries names only, never skill instructions.
	raw, _ := json.Marshal(payload)
	if strings.Contains(string(raw), "Skill guidance (load before substantive work)") {
		t.Fatalf("intent payload must not embed skill instructions: %s", raw)
	}

	node := &db.Node{ID: 42, Payload: raw, State: "open"}
	task := renderIntentTask(node)
	for _, want := range []string{"secure-code-review", "idor-testing", "hints only", "still inspect the full Skill listing", "every other clearly relevant skill"} {
		if !strings.Contains(task, want) {
			t.Fatalf("worker intent missing %q:\n%s", want, task)
		}
	}

	// With no planner recommendation the worker is still told to select skills.
	plain := renderIntentTask(&db.Node{ID: 43, Payload: json.RawMessage(`{"summary":"recon"}`)})
	if strings.Contains(plain, "Planner-recommended skills") {
		t.Fatalf("unexpected recommendation line: %s", plain)
	}
	if !strings.Contains(workerSystem("", "/data/i2"), "inspect its available-skills listing") {
		t.Fatal("worker-side selection must not depend on a planner recommendation")
	}
}

func TestAddIntentSchemaAndCompactExposeSkillHints(t *testing.T) {
	tool := NewToolSet(nil, "planner").addIntent()
	props, _ := tool.InputSchema()["properties"].(map[string]any)
	if props["skills"] == nil {
		t.Fatal("add_intent schema is missing the skills recommendation field")
	}

	node := &db.Node{
		ID:      9,
		State:   "open",
		Payload: json.RawMessage(`{"summary":"test xss","skills":["xss-testing","playwright-cli"]}`),
	}
	compact := compactIntents([]*db.Node{node}, nil, nil)
	if len(compact) != 1 {
		t.Fatalf("compact len = %d", len(compact))
	}
	got, ok := compact[0]["skills"].([]string)
	if !ok || strings.Join(got, ",") != "xss-testing,playwright-cli" {
		t.Fatalf("compact skills = %#v", compact[0]["skills"])
	}
}

func TestRecommendedSkillsAcceptsLegacyAlias(t *testing.T) {
	payload := json.RawMessage(`{"summary":"x","recommended_skills":["a","b","a"]}`)
	got := recommendedSkillsFromPayload(payload)
	if strings.Join(got, ",") != "a,b" {
		t.Fatalf("recommended skills = %v", got)
	}
}
