package validation

import "testing"

func metricCases() []CaseResult {
	return []CaseResult{
		{Case: "detected one", Expected: true, Executed: true, Observed: true, Passed: true, AlertRef: "a1", Evidence: "ev", LatencyMs: 1000},
		{Case: "detected two", Expected: true, Executed: true, Observed: true, Passed: true, AlertRef: "a2", LatencyMs: 3000},
		{Case: "miss", Expected: true, Executed: true, Observed: false, Passed: false, LatencyMs: -1},
		{Case: "benign", Expected: false, Executed: true, Observed: false, Passed: true, LatencyMs: -1},
		{Case: "false positive", Expected: false, Executed: true, Observed: true, Passed: false, AlertRef: "a5", Evidence: "ev", LatencyMs: -1},
		{Case: "not imported", Expected: true, Executed: false, Observed: false, Passed: false, LatencyMs: -1},
	}
}

func TestComputeReportUsesExplicitDenominators(t *testing.T) {
	r := ComputeReport(metricCases())
	if r.TotalCases != 6 || r.ExecutedCases != 5 || r.PositiveCases != 3 || r.NegativeCases != 2 {
		t.Fatalf("counts=%+v", r)
	}
	if r.DetectionNumerator != 2 || r.DetectionDenominator != 3 || r.DetectionRate != 0.6667 {
		t.Fatalf("detection=%+v", r)
	}
	if r.FalsePositiveNumerator != 1 || r.FalsePositiveDenominator != 2 || r.FalsePositiveRate != 0.5 {
		t.Fatalf("false positives=%+v", r)
	}
	if r.LatencyDenominator != 2 || r.LatencyTotalMs != 4000 || r.AverageLatencyMs != 2000 || r.P95LatencyMs != 3000 {
		t.Fatalf("latency=%+v", r)
	}
	if r.EvidenceComplete != 2 || r.EvidenceDenominator != 5 || r.EvidenceRate != 0.4 {
		t.Fatalf("evidence=%+v", r)
	}
}

func TestComputeReportEmptyIsZeroNotNaN(t *testing.T) {
	r := ComputeReport(nil)
	if r.DetectionRate != 0 || r.FalsePositiveRate != 0 || r.EvidenceRate != 0 || r.AverageLatencyMs != 0 {
		t.Fatalf("empty report produced non-zero rates: %+v", r)
	}
}

func TestRegressionGateRejectsMissFalsePositiveLatencyAndCoverage(t *testing.T) {
	budget := Budget{MinDetectionRate: 1, MaxFalsePositiveRate: 0, MaxAverageLatencyMs: 100, MaxP95LatencyMs: 150}
	gate := EvaluateGate(metricCases(), budget)
	if gate.Status != "fail" {
		t.Fatal("regressing results passed the gate")
	}
	sources := map[string]bool{}
	for _, failure := range gate.Failures {
		sources[failure.Source] = true
	}
	for _, source := range []string{"lab", "coverage", "detection", "false_positive", "latency"} {
		if !sources[source] {
			t.Errorf("missing %s failure: %+v", source, gate.Failures)
		}
	}
}

func TestRegressionGateAcceptsCompleteBaselineWithinBudget(t *testing.T) {
	cases := []CaseResult{
		{Case: "attack", Expected: true, Executed: true, Observed: true, Passed: true, AlertRef: "a", Evidence: "signal", LatencyMs: 10},
		{Case: "benign", Expected: false, Executed: true, Observed: false, Passed: true, LatencyMs: 5},
	}
	gate := EvaluateGate(cases, DefaultBudget())
	if gate.Status != "pass" {
		t.Fatalf("valid baseline rejected: %+v", gate.Failures)
	}
}
