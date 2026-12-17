package db

import "testing"

// TestBuiltinSkillVisibilityCoversEngagementSet guards the default visibility
// wiring that makes the Skill meta-tool available to autonomous planner/worker
// sessions. It is intentionally a pure map test: seeding itself is exercised by
// the DB integration tests, while this pins the intended agent × skill set.
func TestBuiltinSkillVisibilityCoversEngagementSet(t *testing.T) {
	required := []string{
		"api-recon",
		"mcp-security-review",
		"fastmcp-runtime",
		"report-generation",
		"osv-scanner",
		"playwright-cli",
		"sql-injection-testing",
		"xss-testing",
	}
	for _, name := range required {
		agents, ok := builtinSkillVisibility[name]
		if !ok {
			t.Fatalf("skill %q is missing from default visibility", name)
		}
		for _, agent := range []string{"planner", "worker", "auto", "pentest"} {
			if !containsString(agents, agent) {
				t.Fatalf("skill %q is not visible to %s: %v", name, agent, agents)
			}
		}
	}
}

func containsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
