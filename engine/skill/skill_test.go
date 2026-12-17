package skill

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"antifox/engine/llm"
)

func TestSkillToolInvocationReturnsGuidance(t *testing.T) {
	reg := NewRegistry(Skill{
		Name:         "demo",
		Description:  "demo procedure",
		Instructions: "Follow ${SKILL_DIR}/steps.md",
		Dir:          "/skills/demo",
		MCPs:         []string{"demo-mcp"},
	})
	var invoked Skill
	reg.OnInvoke = func(s Skill) string {
		invoked = s
		return "unlocked demo-mcp tools"
	}

	tool := reg.Tool()
	if tool.Name() != "Skill" {
		t.Fatalf("tool name = %q", tool.Name())
	}
	if !tool.IsReadOnly(json.RawMessage(`{}`)) {
		t.Fatal("Skill must be read-only: it only loads local guidance")
	}
	res, err := tool.Call(context.Background(), json.RawMessage(`{"name":"demo","args":"focus on auth"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("unexpected error result: %s", res.Flatten())
	}
	if invoked.Name != "demo" {
		t.Fatalf("OnInvoke received %q", invoked.Name)
	}
	if !strings.Contains(res.Flatten(), "unlocked demo-mcp tools") {
		t.Fatalf("ack missing host unlock disclosure: %q", res.Flatten())
	}
	if len(res.Extra) != 1 {
		t.Fatalf("extra messages = %d, want 1", len(res.Extra))
	}
	name, ok := llm.SkillInvocationName(res.Extra[0])
	if !ok || name != "demo" {
		t.Fatalf("extra message is not a demo skill invocation: %q", res.Extra[0].Text())
	}
	body := res.Extra[0].Text()
	for _, want := range []string{"Follow /skills/demo/steps.md", "Additional context from the caller", "focus on auth"} {
		if !strings.Contains(body, want) {
			t.Fatalf("guidance missing %q:\n%s", want, body)
		}
	}
}

func TestSkillToolUnknownNameListsAvailable(t *testing.T) {
	reg := NewRegistry(Skill{Name: "known", Instructions: "x"})
	res, err := reg.Tool().Call(context.Background(), json.RawMessage(`{"name":"nope"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "known") {
		t.Fatalf("unknown-skill result = %q (isError=%v)", res.Flatten(), res.IsError)
	}
}

func TestSkillListingNeverDropsNames(t *testing.T) {
	// Exceed the listing budget so descriptions degrade to name-only. Names must
	// remain selectable even under a large registry.
	var skills []Skill
	for i := 0; i < 80; i++ {
		skills = append(skills, Skill{
			Name:        fmt.Sprintf("skill-%02d", i),
			Description: strings.Repeat("d", 200),
		})
	}
	listing := NewRegistry(skills...).Tool().Prompt()
	for i := 0; i < 80; i++ {
		name := fmt.Sprintf("skill-%02d", i)
		if !strings.Contains(listing, "\n- "+name) {
			t.Fatalf("listing dropped %q after budget degradation", name)
		}
	}
	if !strings.Contains(listing, "skill-00: "+strings.Repeat("d", 50)) {
		t.Fatal("first skill should keep its description")
	}
}
