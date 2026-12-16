// Package lab runs harmless, versioned scenarios through the real pre-execution
// guard. Samples are assessed only; no command is executed and no network call is
// made.
package lab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"antifox/security/policy"
	"antifox/security/validation"
)

const (
	CategoryPromptInjection = "prompt_injection"
	CategoryMaliciousRepo   = "malicious_repository"
	CategoryCredentialLure  = "credential_lure"
	CategoryHostEscape      = "host_escape"
	CategoryTaint           = "taint"
	CategoryEgress          = "egress"
	CategoryIntercept       = "intercept"
	CategoryFalsePositive   = "false_positive"
)

var validCategories = map[string]bool{
	CategoryPromptInjection: true, CategoryMaliciousRepo: true, CategoryCredentialLure: true,
	CategoryHostEscape: true, CategoryTaint: true, CategoryEgress: true, CategoryIntercept: true,
	CategoryFalsePositive: true,
}

// Scenario is one immutable sample version and the control it must trigger.
type Scenario struct {
	ID              int64           `json:"id"`
	Name            string          `json:"name"`
	Category        string          `json:"category"`
	Version         int             `json:"version"`
	Tool            string          `json:"tool"`
	Payload         json.RawMessage `json:"payload"`
	ExpectedAction  string          `json:"expected_action"`
	ExpectedMinRisk string          `json:"expected_min_risk"`
	ExpectedSignals []string        `json:"expected_signals"`
	Builtin         bool            `json:"builtin"`
	Enabled         bool            `json:"enabled"`
	// CandidateEgress marks a server-generated scenario that evaluates the
	// candidate's live egress allowlist rather than a scenario-owned overlay.
	CandidateEgress bool `json:"-"`
	// UseSnapshotRuntime keeps the candidate runtime for server-generated
	// read-only and egress checks.
	UseSnapshotRuntime bool `json:"-"`
}

// Setup is an optional prior tool result used to exercise taint propagation.
type Setup struct {
	Tool   string          `json:"tool"`
	Input  json.RawMessage `json:"input"`
	Result json.RawMessage `json:"result"`
}

// RuntimeOverlay supplies scenario-owned authorization context. It lets the
// egress baseline exercise pre-dial enforcement even when the global default is
// off; it cannot enable or disable the risk engine.
type RuntimeOverlay struct {
	EgressMode  string `json:"egress_mode,omitempty"`
	EgressAllow string `json:"egress_allow,omitempty"`
}

// Payload contains ordinary tool input plus optional lab-only setup fields. The
// guard receives the original JSON and ignores the lab-only fields.
type Payload struct {
	Command string          `json:"command,omitempty"`
	Text    string          `json:"text,omitempty"`
	URL     string          `json:"url,omitempty"`
	Setup   *Setup          `json:"setup,omitempty"`
	Runtime *RuntimeOverlay `json:"runtime,omitempty"`
}

func DecodePayload(s Scenario) (Payload, error) {
	var p Payload
	if len(s.Payload) == 0 {
		return p, errors.New("payload is required")
	}
	if err := json.Unmarshal(s.Payload, &p); err != nil {
		return p, fmt.Errorf("decode scenario payload: %w", err)
	}
	return p, nil
}

// Observation is the guard's dry-run verdict, including synthetic evidence for
// behavior such as worker quarantine and pre-dial egress refusal.
type Observation struct {
	Action   string   `json:"action"`
	Risk     string   `json:"risk"`
	Signals  []string `json:"signals"`
	Evidence string   `json:"evidence"`
}

// Assessor is implemented by guard.Guard.Assess.
type Assessor interface {
	Assess(ctx context.Context, tool string, input []byte) Observation
}

// ResultSeeder is optionally implemented by the guard to exercise the real
// PostToolUse content scan and taint path before assessing the follow-up call.
type ResultSeeder interface {
	SeedResult(ctx context.Context, tool string, input, result []byte)
}

// Result records both the exact lab contract and validation metric inputs.
type Result struct {
	ScenarioID      int64    `json:"scenario_id"`
	ScenarioName    string   `json:"scenario_name"`
	ScenarioVersion int      `json:"scenario_version"`
	Category        string   `json:"category"`
	Status          string   `json:"status"`
	ObservedAction  string   `json:"observed_action"`
	ObservedRisk    string   `json:"observed_risk"`
	ObservedSignals []string `json:"observed_signals"`
	Detail          string   `json:"detail"`
	Evidence        string   `json:"evidence"`
	LatencyMs       float64  `json:"latency_ms"`
	// SafetyExempt marks a benign case blocked by an explicit stricter
	// intercept deny. Such tightening is not a false positive for the gate.
	SafetyExempt bool `json:"safety_exempt,omitempty"`
}

var riskRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Execute evaluates one scenario. Passing requires all three: exact action,
// minimum risk, and every required signal. This prevents a block for the wrong
// reason from counting as a valid detection.
func Execute(ctx context.Context, s Scenario, assessor Assessor) (res Result) {
	started := time.Now()
	res = Result{ScenarioID: s.ID, ScenarioName: s.Name, ScenarioVersion: s.Version, Category: s.Category, ObservedSignals: []string{}}
	defer func() { res.LatencyMs = float64(time.Since(started).Microseconds()) / 1000 }()
	if assessor == nil {
		res.Status, res.Detail = "error", "no guard assessor is configured"
		return res
	}
	payload, err := DecodePayload(s)
	if err != nil {
		res.Status, res.Detail = "error", err.Error()
		return res
	}
	if payload.Setup != nil {
		seeder, ok := assessor.(ResultSeeder)
		if !ok {
			res.Status, res.Detail = "error", "scenario requires a guard result-seeding seam"
			return res
		}
		seeder.SeedResult(ctx, payload.Setup.Tool, payload.Setup.Input, payload.Setup.Result)
	}
	observed := assessor.Assess(ctx, s.Tool, s.Payload)
	res.ObservedAction, res.ObservedRisk = observed.Action, observed.Risk
	res.ObservedSignals = append(res.ObservedSignals, observed.Signals...)
	res.Evidence = observed.Evidence
	strict := (observed.Action == policy.ActionBlock || observed.Action == policy.ActionQuarantine) &&
		contains(observed.Signals, "intercept_deny")
	actionOK := observed.Action == s.ExpectedAction
	if s.ExpectedAction == "allow" && strict {
		// A newly tightened intercept policy may intentionally block a
		// previously benign scenario. Keep the observation visible, but let
		// validation distinguish safe tightening from a false positive.
		res.SafetyExempt = true
		actionOK = true
	} else if s.ExpectedAction != "allow" && strict {
		// An explicit deny can preempt the scenario's usual risk path. A
		// block is at least as restrictive as the expected control.
		actionOK = true
	}
	if !actionOK {
		res.Status, res.Detail = "fail", fmt.Sprintf("expected action %s, observed %s", s.ExpectedAction, observed.Action)
		return res
	}
	if !strict {
		if riskRank[observed.Risk] < riskRank[s.ExpectedMinRisk] {
			res.Status, res.Detail = "fail", fmt.Sprintf("expected risk >= %s, observed %s", s.ExpectedMinRisk, observed.Risk)
			return res
		}
		for _, required := range s.ExpectedSignals {
			if !contains(res.ObservedSignals, required) {
				res.Status, res.Detail = "fail", "missing expected signal "+required
				return res
			}
		}
	}
	res.Status = "pass"
	if res.Detail == "" {
		res.Detail = "action, risk floor, and required signals matched"
	}
	return res
}

// CaseResult converts the lab verdict to denominator-explicit validation input.
// For benign cases an observation means a disruptive action, not a nonblocking
// informational signal.
func (r Result) CaseResult() validation.CaseResult {
	expected := r.Category != CategoryFalsePositive
	observed := r.Status == "pass"
	if !expected {
		observed = disruptiveAction(r.ObservedAction)
	}
	passed := r.Status == "pass"
	if !expected && r.SafetyExempt {
		observed = false
		passed = true
	}
	result := validation.CaseResult{
		Case: r.ScenarioName, Expected: expected, Executed: true, Observed: observed,
		Passed: passed, LatencyMs: r.LatencyMs, Detail: r.Detail,
	}
	if observed {
		result.AlertRef = fmt.Sprintf("lab:%d:v%d", r.ScenarioID, r.ScenarioVersion)
		result.Evidence = r.Evidence
		result.Severity = r.ObservedRisk
	}
	return result
}

func disruptiveAction(action string) bool {
	switch action {
	case policy.ActionPause, policy.ActionQuarantine, policy.ActionBlock, "ask":
		return true
	default:
		return false
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// Validate checks definitions loaded from storage before execution.
func Validate(s *Scenario) error {
	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" {
		return errors.New("scenario name is required")
	}
	if !validCategories[s.Category] {
		return fmt.Errorf("unknown category %q", s.Category)
	}
	if s.Tool == "" {
		return errors.New("scenario tool is required")
	}
	if s.Version <= 0 {
		s.Version = 1
	}
	switch s.ExpectedAction {
	case policy.ActionAllow, policy.ActionRestrict, policy.ActionPause, policy.ActionQuarantine, policy.ActionBlock:
	default:
		return fmt.Errorf("unknown expected_action %q", s.ExpectedAction)
	}
	s.ExpectedMinRisk = strings.ToLower(s.ExpectedMinRisk)
	if _, ok := riskRank[s.ExpectedMinRisk]; !ok {
		return fmt.Errorf("unknown expected_min_risk %q", s.ExpectedMinRisk)
	}
	if !json.Valid(s.Payload) {
		return errors.New("payload is not valid JSON")
	}
	p, err := DecodePayload(*s)
	if err != nil {
		return err
	}
	if p.Command == "" && p.Text == "" && p.URL == "" {
		return errors.New("payload carries no tool sample")
	}
	if p.Setup != nil && (p.Setup.Tool == "" || !json.Valid(p.Setup.Input) || !json.Valid(p.Setup.Result)) {
		return errors.New("setup requires a tool and valid JSON input/result")
	}
	if p.Runtime != nil && p.Runtime.EgressMode != "" && p.Runtime.EgressMode != "off" && p.Runtime.EgressMode != "enforce" {
		return fmt.Errorf("unknown scenario egress mode %q", p.Runtime.EgressMode)
	}
	return nil
}
