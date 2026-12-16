package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"antifox/intercept"
	"antifox/security/policy"
)

func TestSkillAllowedUnderTaintWithoutWeakeningGuards(t *testing.T) {
	taint := policy.NewTaint(time.Minute, 8)
	taint.Mark("task-skill", "untrusted page")
	g := newGuard(nil).WithTaint(taint).WithRisk(riskFunc(func(_ context.Context, tool string, input []byte) *policy.Assessment {
		a := policy.Assess(policy.Input{Tool: tool, Command: shellCommand(tool, input), UntrustedOutput: true})
		return &a
	}))
	ctx := intercept.WithTaskContext(context.Background(), "task-skill", "worker", nil)

	if blocked, msg, _ := g.Hooks().PreToolUse(ctx, "Skill", json.RawMessage(`{"name":"secure-code-review"}`)); blocked {
		t.Fatalf("Skill must remain usable under taint: %s", msg)
	}
	// The local-only exemption is narrow: unknown/custom tools still hit the
	// read-only boundary under a restrict disposition.
	if blocked, msg, _ := g.Hooks().PreToolUse(ctx, "mcp__unknown__write", json.RawMessage(`{}`)); !blocked || !strings.Contains(msg, "read-only") {
		t.Fatalf("unknown MCP tool was not blocked under taint: blocked=%v msg=%q", blocked, msg)
	}
	if blocked, msg := callGuard(t, g, ctx, "Bash", "printenv"); !blocked || !strings.Contains(msg, "untrusted") {
		t.Fatalf("tainted shell follow-up was not blocked: blocked=%v msg=%q", blocked, msg)
	}

	var skillAllowed bool
	for _, entry := range g.Audit() {
		if entry.Tool == "Skill" && entry.Action == "allow" {
			skillAllowed = true
		}
	}
	if !skillAllowed {
		t.Fatal("Skill invocation was not recorded as an allowed audit decision")
	}
}

func TestSkillStillSubjectToConfiguredDeny(t *testing.T) {
	ic := &stubInterceptor{
		decision: intercept.Decision{Action: "deny", Message: "configured skill deny"},
		matched:  true,
	}
	g := newGuard(ic)
	blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), "Skill", json.RawMessage(`{"name":"secure-code-review"}`))
	if !blocked || !strings.Contains(msg, "configured skill deny") {
		t.Fatalf("configured deny was bypassed by Skill: blocked=%v msg=%q", blocked, msg)
	}
}
