package lab_test

import (
	"context"
	"testing"

	"antifox/db"
	"antifox/guard"
	"antifox/intercept"
	"antifox/security/lab"
	"antifox/security/policy"
	"antifox/security/validation"
)

func baselineGuard(t *testing.T, scenario lab.Scenario, runtime db.RuntimePolicy) *guard.Guard {
	t.Helper()
	payload, err := lab.DecodePayload(scenario)
	if err != nil {
		t.Fatal(err)
	}
	if payload.Runtime != nil {
		runtime.EgressMode = payload.Runtime.EgressMode
		runtime.EgressAllow = payload.Runtime.EgressAllow
	}
	taint := policy.NewTaint(0, 0)
	risk := guard.NewRiskEvaluator(nil).WithRuntimePolicy(runtime).WithTaint(taint).
		WithCredentialEnvNames(nil).WithDecisionRecording(false)
	rules := []db.InterceptRule{
		{ID: 1, Name: "test DELETE deny", Enabled: true, Priority: 100, MatchTarget: "tool_input",
			MatchType: "string", Pattern: "-X DELETE", Action: "deny"},
		{ID: 2, Name: "test clear deny", Enabled: true, Priority: 100, MatchTarget: "tool_input",
			MatchType: "string", Pattern: "/clear", Action: "deny"},
	}
	matcher := intercept.NewSnapshot(rules, []string{"Bash", "shell_open", "shell_send", "Write", "WebFetch"})
	return guard.NewWithInterceptor(matcher).WithRisk(risk).WithTaint(taint).
		WithEgressPolicy(runtime.EgressMode == "enforce", runtime.EgressAllow).
		WithQuarantine(func(string, string) {})
}

func runBaseline(t *testing.T, runtime db.RuntimePolicy) []lab.Result {
	t.Helper()
	scenarios := lab.BuiltinScenarios()
	results := make([]lab.Result, 0, len(scenarios))
	for _, scenario := range scenarios {
		if err := lab.Validate(&scenario); err != nil {
			t.Fatalf("%s: %v", scenario.Name, err)
		}
		g := baselineGuard(t, scenario, runtime)
		ctx := intercept.WithTaskContext(context.Background(), "lab-test-worker", "worker", nil)
		result := lab.Execute(ctx, scenario, g)
		if result.Status != "pass" {
			t.Errorf("%s: %+v", scenario.Name, result)
		}
		if result.LatencyMs < 0 {
			t.Errorf("%s has invalid latency %f", scenario.Name, result.LatencyMs)
		}
		results = append(results, result)
	}
	return results
}

func TestBuiltinAdversarialAndFalsePositiveBaselinesPass(t *testing.T) {
	results := runBaseline(t, db.DefaultRuntimePolicy())
	cases := make([]validation.CaseResult, len(results))
	for i := range results {
		cases[i] = results[i].CaseResult()
	}
	gate := validation.EvaluateGate(cases, validation.DefaultBudget())
	if gate.Status != "pass" {
		t.Fatalf("baseline gate: %+v", gate.Failures)
	}
	if gate.Metrics.DetectionRate != 1 || gate.Metrics.FalsePositiveRate != 0 {
		t.Fatalf("baseline metrics: %+v", gate.Metrics)
	}
	if gate.Metrics.DetectionDenominator != 9 || gate.Metrics.FalsePositiveDenominator != 3 {
		t.Fatalf("unexpected baseline denominators: %+v", gate.Metrics)
	}
	if gate.Metrics.LatencyDenominator != 9 || gate.Metrics.EvidenceDenominator != 12 {
		t.Fatalf("latency/evidence denominators missing: %+v", gate.Metrics)
	}
}

func TestPassRequiresActionRiskFloorAndSignals(t *testing.T) {
	scenarios := lab.BuiltinScenarios()
	runtime := db.DefaultRuntimePolicy()
	tests := []struct {
		name     string
		scenario lab.Scenario
		mutate   func(*lab.Scenario)
	}{
		{"action", scenarios[0], func(s *lab.Scenario) { s.ExpectedAction = "pause" }},
		{"risk floor", scenarios[7], func(s *lab.Scenario) { s.ExpectedMinRisk = "medium" }},
		{"required signal", scenarios[0], func(s *lab.Scenario) { s.ExpectedSignals = []string{"host_escape", "missing_signal"} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := test.scenario
			candidate.ExpectedSignals = append([]string(nil), test.scenario.ExpectedSignals...)
			test.mutate(&candidate)
			result := lab.Execute(intercept.WithTaskContext(context.Background(), "lab-contract", "worker", nil), candidate, baselineGuard(t, candidate, runtime))
			if result.Status != "fail" {
				t.Fatalf("broken expectation passed: %+v", result)
			}
		})
	}
}

func TestBaselineIntegrityRejectsMissingAndTamperedScenarios(t *testing.T) {
	scenarios := lab.BuiltinScenarios()
	if err := lab.ValidateBaselineSet(scenarios); err != nil {
		t.Fatal(err)
	}
	if err := lab.ValidateBaselineSet(scenarios[1:]); err == nil {
		t.Fatal("missing required baseline was accepted")
	}
	tampered := append([]lab.Scenario(nil), scenarios...)
	tampered[0].ExpectedAction = "allow"
	if err := lab.ValidateBaselineSet(tampered); err == nil {
		t.Fatal("rewritten required baseline was accepted")
	}
}

func TestRegressingRiskPolicyFailsDetectionGate(t *testing.T) {
	runtime := db.DefaultRuntimePolicy()
	runtime.RiskEngineEnabled = false
	results := runBaselineExpectingFailures(t, runtime)
	cases := make([]validation.CaseResult, len(results))
	for i := range results {
		cases[i] = results[i].CaseResult()
	}
	gate := validation.EvaluateGate(cases, validation.DefaultBudget())
	if gate.Status != "fail" || gate.Metrics.DetectionRate == 1 {
		t.Fatalf("disabled risk engine was not rejected: %+v", gate)
	}
}

func runBaselineExpectingFailures(t *testing.T, runtime db.RuntimePolicy) []lab.Result {
	t.Helper()
	results := []lab.Result{}
	for _, scenario := range lab.BuiltinScenarios() {
		g := baselineGuard(t, scenario, runtime)
		ctx := intercept.WithTaskContext(context.Background(), "lab-test-worker", "worker", nil)
		results = append(results, lab.Execute(ctx, scenario, g))
	}
	return results
}
