package db

import (
	"testing"
	"time"
)

func TestRetryRuleClampedAndInterval(t *testing.T) {
	got := (RetryRule{Attempts: -99, IntervalMS: -5}).Clamped()
	if got.Attempts != -1 || got.IntervalMS != 0 || got.Interval() != 0 {
		t.Fatalf("negative rule clamped to %+v, want attempts=-1 interval=0", got)
	}
	got = (RetryRule{Attempts: 100, IntervalMS: maxRetryIntervalMS + 1}).Clamped()
	if got.Attempts != maxRetryAttempts || got.IntervalMS != maxRetryIntervalMS {
		t.Fatalf("large rule clamped to %+v", got)
	}
	if d := (RetryRule{IntervalMS: 250}).Interval(); d != 250*time.Millisecond {
		t.Fatalf("Interval() = %v, want 250ms", d)
	}
}

func TestLLMRetryPolicyStoreAndMalformedFallback(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	previous, existed, _ := d.GetSetting(settingLLMRetryPolicy)
	t.Cleanup(func() {
		if existed {
			_ = d.SetSetting(settingLLMRetryPolicy, previous)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, settingLLMRetryPolicy)
		}
	})

	want := LLMRetryPolicy{Breaker: RetryRule{Attempts: 2, IntervalMS: 90_000}}
	if err := d.SetLLMRetryPolicy(want); err != nil {
		t.Fatal(err)
	}
	if got := d.LLMRetryPolicy(); got != want {
		t.Fatalf("LLMRetryPolicy() = %+v, want %+v", got, want)
	}
	if err := d.SetSetting(settingLLMRetryPolicy, "not-json"); err != nil {
		t.Fatal(err)
	}
	if got := d.LLMRetryPolicy(); got != (LLMRetryPolicy{}) {
		t.Fatalf("malformed policy = %+v, want zero defaults", got)
	}
}
