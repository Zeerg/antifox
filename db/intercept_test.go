package db

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestInterceptRuleExpiryRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expiry := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)
	rule, err := d.CreateInterceptRule("intercept expiry round-trip test", "tool_name", "string", "Bash", "allow", "", 0, true, false, 60, "deny", &expiry)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })
	if rule.ExpiresAt == nil || !rule.ExpiresAt.Equal(expiry) {
		t.Fatalf("created expiry = %v, want %v", rule.ExpiresAt, expiry)
	}

	rules, err := d.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, got := range rules {
		if got.ID == rule.ID {
			found = true
			if got.ExpiresAt == nil || !got.ExpiresAt.Equal(expiry) {
				t.Fatalf("listed expiry = %v, want %v", got.ExpiresAt, expiry)
			}
		}
	}
	if !found {
		t.Fatal("created rule missing from ListInterceptRules")
	}

	rule, err = d.UpdateInterceptRule(rule.ID, rule.Name, rule.MatchTarget, rule.MatchType, rule.Pattern, rule.Action, rule.Message, rule.Priority, rule.Enabled, rule.TimeoutEnabled, rule.TimeoutSeconds, rule.TimeoutAction, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rule.ExpiresAt != nil {
		t.Fatalf("cleared expiry = %v, want nil", rule.ExpiresAt)
	}
}

func TestResolveInterceptAllowsOnlyOneDecision(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	for iteration := 0; iteration < 8; iteration++ {
		pendingID, err := d.CreateInterceptPending(0, 0, "intercept-resolve-race-test", "test", "Bash", []byte(`{"command":"id"}`))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pendingID) })

		const competitors = 12
		start := make(chan struct{})
		errCh := make(chan error, competitors)
		var winners atomic.Int32
		var wg sync.WaitGroup
		for competitor := 0; competitor < competitors; competitor++ {
			status := []string{"allowed", "denied", "timeout"}[competitor%3]
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				resolved, err := d.ResolveIntercept(pendingID, status)
				if err != nil {
					errCh <- err
					return
				}
				if resolved {
					winners.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Errorf("resolve race: %v", err)
		}
		if got := winners.Load(); got != 1 {
			t.Fatalf("iteration %d: %d decisions won, want exactly 1", iteration, got)
		}

		saved, err := d.GetInterceptPending(pendingID)
		if err != nil || saved == nil {
			t.Fatalf("get resolved intercept: saved=%+v err=%v", saved, err)
		}
		if saved.Status == "pending" || saved.DecidedAt == nil {
			t.Fatalf("iteration %d: unresolved saved state: %+v", iteration, saved)
		}
		status, decidedAt := saved.Status, *saved.DecidedAt

		for _, lateStatus := range []string{"allowed", "denied", "timeout"} {
			resolved, err := d.ResolveIntercept(pendingID, lateStatus)
			if err != nil {
				t.Fatal(err)
			}
			if resolved {
				t.Fatalf("late %q decision overwrote %q", lateStatus, status)
			}
		}
		saved, err = d.GetInterceptPending(pendingID)
		if err != nil {
			t.Fatal(err)
		}
		if saved.Status != status || saved.DecidedAt == nil || !saved.DecidedAt.Equal(decidedAt) {
			t.Fatalf("double decision rewrote state: before=%q/%v after=%q/%v", status, decidedAt, saved.Status, saved.DecidedAt)
		}
	}
}
