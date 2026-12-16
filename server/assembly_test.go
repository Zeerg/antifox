package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"antifox/agent"
	"antifox/db"
	"antifox/engine/skill"
	actool "antifox/engine/tool"
)

// hasSkillTool reports whether the packed tool set contains the Skill meta-tool.
func hasSkillTool(tools []actool.CoreTool) bool {
	for _, t := range tools {
		if t.Name() == "Skill" {
			return true
		}
	}
	return false
}

// TestAssembleVisibleSkill verifies a filesystem skill made visible to an agent is
// packed into that agent's tool set (as the single Skill meta-tool) via the wired
// ToolAugment hook. Skills live on disk under skillDir; visibility is a per-agent
// (agent × skill_name) row keyed by the skill's directory name.
func writeSkillFixture(t *testing.T, dir, name, description string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
		t.Fatal(err)
	}
	md := "---\nname: " + name + "\ndescription: " + description + "\n---\nUse " + name + " guidance."
	if err := os.WriteFile(filepath.Join(dir, name, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadVisibleSkillRegistryIncludesEngagementSet(t *testing.T) {
	intended := []string{
		"secure-code-review",
		"mcp-security-review",
		"fastmcp-runtime",
		"report-generation",
		"osv-scanner",
		"playwright-cli",
	}
	skillDir := t.TempDir()
	for _, name := range intended {
		writeSkillFixture(t, skillDir, name, "Use for "+name+" work.")
	}

	reg := loadVisibleSkillRegistry(skillDir, intended)
	if reg == nil {
		t.Fatal("expected a registry for the visible engagement skills")
	}
	listing := reg.Tool().Prompt()
	for _, name := range intended {
		if !strings.Contains(listing, "\n- "+name+":") {
			t.Fatalf("Skill listing is missing %q:\n%s", name, listing)
		}
	}

	// Visibility remains per-agent: a narrower grant does not inherit the rest.
	only := loadVisibleSkillRegistry(skillDir, []string{"secure-code-review"})
	if only == nil || len(only.List()) != 1 || only.List()[0].Name != "secure-code-review" {
		t.Fatalf("per-agent visibility leaked: %#v", only)
	}
	if empty := loadVisibleSkillRegistry(skillDir, nil); empty != nil {
		t.Fatal("no visible skills should mean no Skill registry")
	}
}

// TestAssembleWorkerEngagementSkillSet verifies that a worker's assembled
// toolset contains the Skill meta-tool and that its listing exposes the intended
// engagement skills (including the ones omitted by older defaults).
func TestAssembleWorkerEngagementSkillSet(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer pg.Close()

	worker, _ := pg.GetAgentByKey("worker")
	if worker == nil {
		t.Fatal("worker agent missing")
	}
	orig, _ := pg.AgentSkillNames(worker.ID)
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(worker.ID, orig) })

	intended := []string{
		"secure-code-review",
		"mcp-security-review",
		"fastmcp-runtime",
		"report-generation",
		"osv-scanner",
		"playwright-cli",
	}
	skillDir := t.TempDir()
	for _, name := range intended {
		writeSkillFixture(t, skillDir, name, "Use for "+name+" work.")
	}
	if err := pg.SetAgentSkillVisibility(worker.ID, intended); err != nil {
		t.Fatal(err)
	}

	wireAgentAugment(pg, skillDir, nil)
	t.Cleanup(func() { agent.ToolAugment = nil })

	extra, _, cleanup := agent.ToolAugment(context.Background(), "worker")
	defer cleanup()
	var skillTool actool.CoreTool
	for _, tool := range extra {
		if tool.Name() == "Skill" {
			skillTool = tool
			break
		}
	}
	if skillTool == nil {
		t.Fatal("worker toolset is missing the Skill meta-tool")
	}
	listing := skillTool.Prompt()
	for _, name := range intended {
		if !strings.Contains(listing, "\n- "+name+":") {
			t.Fatalf("worker Skill listing is missing %q:\n%s", name, listing)
		}
	}

	combined, _, c2 := agent.AugmentTools(context.Background(), "worker", nil)
	defer c2()
	if !hasSkillTool(combined) {
		t.Fatal("AugmentTools did not surface the worker Skill meta-tool")
	}
}

// TestSkillOnInvokeReturnsGuidanceAndUnlocksMCPs exercises the exact host
// OnInvoke wiring used by wireAgentAugment: guidance is returned in Extra and
// the skill's declared MCP tools become callable in this session only.
func TestSkillOnInvokeReturnsGuidanceAndUnlocksMCPs(t *testing.T) {
	reg := skill.NewRegistry(skill.Skill{
		Name:         "demo-skill",
		Dir:          "/skills/demo-skill",
		Instructions: "Follow the demo procedure.",
		MCPs:         []string{"secret"},
	})
	unlock := actool.NewUnlockSet()
	serverTools := map[string][]string{
		"secret": {"mcp__secret__read"},
		"global": {"mcp__global__read"},
	}
	globalSet := map[string]bool{"mcp__global__read": true}
	unlockSkill := func(name string) {
		if s, ok := reg.Get(name); ok {
			for _, srv := range s.MCPs {
				unlock.Add(serverTools[srv]...)
			}
		}
	}
	wireSkillOnInvoke(nil, "worker", reg, unlockSkill, serverTools, globalSet)

	if unlock.Has("mcp__secret__read") {
		t.Fatal("skill-gated MCP must start locked")
	}
	res, err := reg.Tool().Call(context.Background(), json.RawMessage(`{"name":"demo-skill"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Extra) != 1 || !strings.Contains(res.Extra[0].Text(), "Follow the demo procedure.") {
		t.Fatalf("skill guidance missing from tool result: %#v", res.Extra)
	}
	if !unlock.Has("mcp__secret__read") {
		t.Fatal("invoking the skill did not unlock its declared MCP")
	}
	if unlock.Has("mcp__global__read") {
		t.Fatal("unrelated global MCP should not be touched")
	}
	if !strings.Contains(res.Flatten(), "mcp__secret__read") {
		t.Fatalf("ack did not reveal the unlocked tool: %q", res.Flatten())
	}
}

func TestAssembleVisibleSkill(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer pg.Close()

	// Filesystem skill fixture: <skillDir>/t-assemble/SKILL.md. The directory name
	// (t-assemble) is the visibility key matched against AgentSkillNames.
	skillDir := t.TempDir()
	const skillName = "t-assemble"
	if err := os.MkdirAll(filepath.Join(skillDir, skillName), 0o755); err != nil {
		t.Fatal(err)
	}
	md := "---\nname: t-assemble\ndescription: do the thing\n---\ndo the thing"
	if err := os.WriteFile(filepath.Join(skillDir, skillName, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}

	wireAgentAugment(pg, skillDir, nil)
	t.Cleanup(func() { agent.ToolAugment = nil })

	ag, _ := pg.GetAgentByKey("planner")
	if ag == nil {
		t.Fatal("planner agent missing")
	}

	// Isolate this test from whatever skill visibility the planner already has in the
	// shared DB: clear it now, restore it on cleanup.
	orig, _ := pg.AgentSkillNames(ag.ID)
	if err := pg.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, orig) })

	// before: skill not visible → no Skill meta-tool
	extra, _, cleanup := agent.ToolAugment(context.Background(), "planner")
	cleanup()
	if hasSkillTool(extra) {
		t.Fatalf("expected no Skill meta-tool before the skill is made visible")
	}

	// make the skill visible to planner
	if err := pg.ToggleSkillVisibility(ag.ID, skillName, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.ToggleSkillVisibility(ag.ID, skillName, false) })

	// after: the Skill meta-tool is packed in
	extra, _, cleanup = agent.ToolAugment(context.Background(), "planner")
	defer cleanup()
	if !hasSkillTool(extra) {
		t.Fatalf("expected the Skill meta-tool after making the skill visible")
	}

	// AugmentTools appends extra to base without filtering base
	combined, _, c2 := agent.AugmentTools(context.Background(), "planner", nil)
	defer c2()
	if !hasSkillTool(combined) {
		t.Fatalf("AugmentTools should surface the Skill meta-tool")
	}
}
