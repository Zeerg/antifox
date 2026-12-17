package db

import (
	"encoding/json"
	"fmt"
	"time"
)

// LLM reliability policy is stored as one settings value so existing databases
// need no migration. Only the process-wide breaker is exposed so far; the rule shape
// leaves room for the remaining retry layers without changing its JSON format.
const settingLLMRetryPolicy = "llm_retry_policy"

// RetryRule is a retry/breaker knob pair. Attempts 0 means the built-in default,
// a negative value disables that layer, and a positive value sets the threshold.
// IntervalMS 0 keeps the built-in timing policy; a positive value sets a fixed
// interval or cooldown.
type RetryRule struct {
	Attempts   int `json:"attempts"`
	IntervalMS int `json:"interval_ms"`
}

// Interval returns the configured fixed duration, or 0 when unset.
func (r RetryRule) Interval() time.Duration {
	if r.IntervalMS <= 0 {
		return 0
	}
	return time.Duration(r.IntervalMS) * time.Millisecond
}

const (
	maxRetryAttempts   = 20
	maxRetryIntervalMS = 3600_000
)

// Clamped bounds values from hand-crafted API requests to safe operational
// ranges. Negative attempts collapse to -1 (explicitly disabled).
func (r RetryRule) Clamped() RetryRule {
	if r.Attempts < -1 {
		r.Attempts = -1
	}
	if r.Attempts > maxRetryAttempts {
		r.Attempts = maxRetryAttempts
	}
	if r.IntervalMS < 0 {
		r.IntervalMS = 0
	}
	if r.IntervalMS > maxRetryIntervalMS {
		r.IntervalMS = maxRetryIntervalMS
	}
	return r
}

// LLMRetryPolicy holds global LLM reliability settings. Breaker.Attempts is the
// consecutive-transient-failure threshold (default 3, -1 disables soft trips);
// Breaker.IntervalMS optionally replaces the 1/5/30-minute cooldown ladder.
type LLMRetryPolicy struct {
	Breaker RetryRule `json:"breaker"`
}

// Clamped returns the policy with every configured rule bounded.
func (p LLMRetryPolicy) Clamped() LLMRetryPolicy {
	p.Breaker = p.Breaker.Clamped()
	return p
}

// LLMRetryPolicy reads the global policy. Missing or malformed settings preserve
// the zero policy, whose behavior matches the historical hard-coded defaults.
func (d *DB) LLMRetryPolicy() LLMRetryPolicy {
	var p LLMRetryPolicy
	if d == nil {
		return p
	}
	raw, ok, err := d.GetSetting(settingLLMRetryPolicy)
	if err != nil || !ok || raw == "" {
		return p
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return LLMRetryPolicy{}
	}
	return p.Clamped()
}

// SetLLMRetryPolicy persists the bounded global policy.
func (d *DB) SetLLMRetryPolicy(p LLMRetryPolicy) error {
	raw, err := json.Marshal(p.Clamped())
	if err != nil {
		return fmt.Errorf("marshal LLM retry policy: %w", err)
	}
	if err := d.SetSetting(settingLLMRetryPolicy, string(raw)); err != nil {
		return fmt.Errorf("save LLM retry policy: %w", err)
	}
	return nil
}
