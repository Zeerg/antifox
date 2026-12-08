package db

import (
	"encoding/json"
	"slices"
	"testing"
)

// testDSN returns the configured DSN, skipping the test when neither the env var
// nor a config file supplies one (DSN no longer has a built-in default).
func testDSN(t *testing.T) string {
	t.Helper()
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	return dsn
}

// TestOpenSeed opens the live dev PG, applies schema, seeds, and verifies the
// builtin agents + their variable catalog exist. Skips if PG is unreachable.
func TestOpenSeed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	wantAgents := len(builtinAgents)
	var agents int
	if err := d.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != wantAgents {
		t.Fatalf("want %d builtin agents, got %d", wantAgents, agents)
	}

	// planner should have at least its seeded catalog vars
	wantPlannerVars := 0
	for _, a := range builtinAgents {
		if a.key == "planner" {
			wantPlannerVars = len(a.vars)
			break
		}
	}
	var plannerVars int
	if err := d.QueryRow(`
SELECT count(*) FROM agent_prompt_vars v
JOIN agents a ON a.id = v.agent_id
WHERE a.key = 'planner'`).Scan(&plannerVars); err != nil {
		t.Fatal(err)
	}
	if plannerVars < wantPlannerVars {
		t.Fatalf("want at least %d planner vars, got %d", wantPlannerVars, plannerVars)
	}

	// re-open must be idempotent (no duplicate agents)
	d2, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if err := d2.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != wantAgents {
		t.Fatalf("after re-open want %d agents, got %d", wantAgents, agents)
	}
}

// TestBackfillMCPPackagePins checks that a built-in MCP row still running the
// bare npx package gets the pinned spec as its first arg, keeping the other
// args, and that a row an operator changed is left alone. Restores the row and
// the flag afterwards. Skips if PG is unreachable.
func TestBackfillMCPPackagePins(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	var origArgs string
	if err := d.QueryRow(`SELECT args::text FROM mcp_servers WHERE name='browser' AND command='npx'`).Scan(&origArgs); err != nil {
		t.Skipf("no npx browser MCP row (%v) — skipping", err)
	}
	origFlag, _, _ := d.GetSetting("mcp_package_pins_v1")
	defer func() {
		d.Exec(`UPDATE mcp_servers SET args=$1::jsonb WHERE name='browser'`, origArgs) //nolint:errcheck
		_ = d.SetSetting("mcp_package_pins_v1", origFlag)
	}()

	run := func(args []string) []string {
		t.Helper()
		raw, _ := json.Marshal(args)
		if _, err := d.Exec(`UPDATE mcp_servers SET args=$1::jsonb WHERE name='browser'`, string(raw)); err != nil {
			t.Fatal(err)
		}
		if err := d.SetSetting("mcp_package_pins_v1", ""); err != nil {
			t.Fatal(err)
		}
		d.backfillMCPPackagePins()
		var got string
		if err := d.QueryRow(`SELECT args::text FROM mcp_servers WHERE name='browser'`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		var out []string
		if err := json.Unmarshal([]byte(got), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	got := run([]string{"@playwright/mcp", "--headless", "--proxy-server", "http://127.0.0.1:8788"})
	want := []string{browserMCPPackage, "--headless", "--proxy-server", "http://127.0.0.1:8788"}
	if !slices.Equal(got, want) {
		t.Fatalf("unpinned seed: want %q, got %q", want, got)
	}

	edited := []string{"-y", "@playwright/mcp", "--headless"}
	if got := run(edited); !slices.Equal(got, edited) {
		t.Fatalf("operator-edited args changed: want %q, got %q", edited, got)
	}
}
