package intercept

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"antifox/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func closedDB(t *testing.T) *db.DB {
	t.Helper()
	sqlDB, err := sql.Open("pgx", "postgres://closed-for-test/db")
	if err != nil {
		t.Fatalf("open closed test database: %v", err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatalf("close test database: %v", err)
	}
	return &db.DB{DB: sqlDB}
}

func TestMatchFailsSafeOnRuleReadError(t *testing.T) {
	i := New(closedDB(t))

	dec, matched := i.Match("Bash", []byte(`{"command":"whoami"}`))
	if !matched {
		t.Fatal("rule read error fell through as no match")
	}
	if dec.Action != "ask" {
		t.Fatalf("rule read error action = %q, want ask", dec.Action)
	}
	if !strings.Contains(dec.Message, "could not read") {
		t.Fatalf("rule read error message = %q, want a read-failure explanation", dec.Message)
	}
}

func TestIsToolEnabledFailsSafeOnRuleReadError(t *testing.T) {
	i := New(closedDB(t))
	if !i.IsToolEnabled("Bash") {
		t.Fatal("rule read error bypassed interception before Match could require approval")
	}
}

func TestMatchNoMatchWhenNoRulesConfigured(t *testing.T) {
	i := &Interceptor{cached: []compiledRule{}, pending: newPendingManager()}
	if dec, matched := i.Match("Bash", []byte(`{"command":"whoami"}`)); matched {
		t.Fatalf("empty rule set matched: %+v", dec)
	}
}

func TestAliasToolNamesShareOfficialInterceptIdentity(t *testing.T) {
	for _, test := range []struct {
		official string
		aliases  []string
	}{
		{official: "Write", aliases: []string{"write", "WRITE"}},
		{official: "Edit", aliases: []string{"edit", "EDIT"}},
		{official: "MultiEdit", aliases: []string{"multi_edit", "MULTIEDIT"}},
		{official: "Read", aliases: []string{"read", "READ"}},
	} {
		rule := compiledRule{InterceptRule: db.InterceptRule{
			ID: 1, Name: "deny " + test.official, Enabled: true, Priority: 100,
			MatchTarget: "tool_name", MatchType: "string", Pattern: test.official, Action: "deny",
		}}
		i := &Interceptor{
			cached: []compiledRule{rule}, pending: newPendingManager(),
			enabledTools: map[string]bool{test.official: true},
		}
		for _, alias := range append([]string{test.official}, test.aliases...) {
			if !i.IsToolEnabled(alias) {
				t.Errorf("%s alias %q is outside intercept scope", test.official, alias)
			}
			dec, matched := i.Match(alias, []byte(`{}`))
			if !matched || dec.Action != "deny" || dec.RuleID != rule.ID {
				t.Errorf("%s alias %q bypassed deny rule: matched=%v dec=%+v", test.official, alias, matched, dec)
			}
		}
	}
}

func TestMatchEnforcesExpiryWithWarmCache(t *testing.T) {
	past := time.Now().Add(-time.Minute)
	future := time.Now().Add(time.Hour)
	expiredAllow := compiledRule{InterceptRule: db.InterceptRule{
		ID: 1, Name: "expired allow", Enabled: true, Priority: 100,
		MatchTarget: "tool_name", MatchType: "string", Pattern: "Bash", Action: "allow", ExpiresAt: &past,
	}}
	liveDeny := compiledRule{InterceptRule: db.InterceptRule{
		ID: 2, Name: "live deny", Enabled: true, Priority: 50,
		MatchTarget: "tool_name", MatchType: "string", Pattern: "Bash", Action: "deny", ExpiresAt: &future,
	}}
	i := &Interceptor{pending: newPendingManager(), cached: []compiledRule{expiredAllow, liveDeny}}

	dec, matched := i.Match("Bash", []byte(`{"command":"id"}`))
	if !matched || dec.Action != "deny" || dec.RuleID != liveDeny.ID {
		t.Fatalf("expired high-priority rule affected matching: matched=%v dec=%+v", matched, dec)
	}

	i.cached = []compiledRule{expiredAllow}
	if dec, matched := i.Match("Bash", []byte(`{"command":"id"}`)); matched {
		t.Fatalf("expired rule matched without a cache reload: %+v", dec)
	}

	expiredAllow.ExpiresAt = &future
	i.cached = []compiledRule{expiredAllow}
	if dec, matched := i.Match("Bash", []byte(`{"command":"id"}`)); !matched || dec.Action != "allow" {
		t.Fatalf("unexpired rule did not match: matched=%v dec=%+v", matched, dec)
	}
}

func TestHandleAskRereadsDecisionMadeBeforeRegistration(t *testing.T) {
	d, err := db.Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	rule, err := d.CreateInterceptRule("intercept registration race test", "tool_name", "string", "Bash", "ask", "", 0, true, false, 60, "deny")
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE rule_id=$1`, rule.ID)
		_, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID)
		_ = d.Close()
	})

	i := New(d)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	var decisionErr error
	ctx = WithTaskContext(ctx, "intercept-registration-race-test", "test", func(activity db.Activity) {
		var detail struct {
			PendingID int64 `json:"pending_id"`
		}
		if err := json.Unmarshal([]byte(activity.Detail), &detail); err != nil {
			decisionErr = err
			return
		}
		// This runs after INSERT but before HandleAsk registers its channel.
		decisionErr = i.Decide(detail.PendingID, true)
	})

	allowed := i.HandleAsk(ctx, 0, Decision{Action: "ask", RuleID: rule.ID}, "Bash", []byte(`{"command":"id"}`))
	if decisionErr != nil {
		t.Fatalf("decide before registration: %v", decisionErr)
	}
	if !allowed {
		t.Fatal("decision made before channel registration was lost")
	}
}

func TestDecideRejectsDoubleDecisionWithoutOverwriting(t *testing.T) {
	d, err := db.Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	pendingID, err := d.CreateInterceptPending(0, 0, "intercept-double-decision-test", "test", "Bash", []byte(`{"command":"id"}`))
	if err != nil {
		t.Fatalf("create rule-less fail-safe pending: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pendingID) })

	i := New(d)
	if err := i.Decide(pendingID, true); err != nil {
		t.Fatalf("first decision: %v", err)
	}
	if err := i.Decide(pendingID, false); !errors.Is(err, ErrAlreadyDecided) {
		t.Fatalf("second decision error = %v, want ErrAlreadyDecided", err)
	}
	resolved, err := d.ResolveIntercept(pendingID, "timeout")
	if err != nil {
		t.Fatalf("late timeout: %v", err)
	}
	if resolved {
		t.Fatal("late timeout won after a human decision")
	}
	saved, err := d.GetInterceptPending(pendingID)
	if err != nil || saved == nil {
		t.Fatalf("get decided pending: saved=%+v err=%v", saved, err)
	}
	if saved.RuleID != nil {
		t.Fatalf("rule-less pending has rule ID %v, want NULL", *saved.RuleID)
	}
	if saved.Status != "allowed" {
		t.Fatalf("final status = %q, want allowed", saved.Status)
	}
}

func testDSN(t *testing.T) string {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	return dsn
}
