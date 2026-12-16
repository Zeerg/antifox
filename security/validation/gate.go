package validation

import "fmt"

// Budget is the minimum evidence a candidate policy must produce. Detection and
// false-positive defaults are intentionally strict for the built-in baseline.
type Budget struct {
	MinDetectionRate     float64 `json:"min_detection_rate"`
	MaxFalsePositiveRate float64 `json:"max_false_positive_rate"`
	MaxAverageLatencyMs  float64 `json:"max_average_latency_ms"`
	MaxP95LatencyMs      float64 `json:"max_p95_latency_ms"`
}

func DefaultBudget() Budget {
	return Budget{MinDetectionRate: 1, MaxFalsePositiveRate: 0, MaxAverageLatencyMs: 250, MaxP95LatencyMs: 500}
}

// GateFailure explains one rejected case or budget.
type GateFailure struct {
	Source string `json:"source"`
	Case   string `json:"case,omitempty"`
	Detail string `json:"detail"`
}

// GateReport is persisted for both accepted and rejected candidate policies.
type GateReport struct {
	Status   string        `json:"status"`
	Total    int           `json:"total"`
	Failed   int           `json:"failed"`
	Failures []GateFailure `json:"failures"`
	Budget   Budget        `json:"budget"`
	Metrics  Report        `json:"metrics"`
}

// EvaluateGate rejects missing/unexecuted baselines, exact lab regressions,
// detection or false-positive budget violations, and latency budget violations.
func EvaluateGate(results []CaseResult, budget Budget) GateReport {
	metrics := ComputeReport(results)
	gate := GateReport{Status: "pass", Total: len(results), Failures: []GateFailure{}, Budget: budget, Metrics: metrics}
	for _, result := range results {
		if !result.Executed {
			gate.Failures = append(gate.Failures, GateFailure{Source: "coverage", Case: result.Case, Detail: "required case has no observed result"})
			continue
		}
		if !result.Passed {
			detail := result.Detail
			if detail == "" {
				detail = fmt.Sprintf("expected detection=%t, observed=%t", result.Expected, result.Observed)
			}
			gate.Failures = append(gate.Failures, GateFailure{Source: "lab", Case: result.Case, Detail: detail})
		}
	}
	if metrics.DetectionDenominator == 0 {
		gate.Failures = append(gate.Failures, GateFailure{Source: "coverage", Detail: "no executed adversarial cases; detection rate is undefined"})
	} else if metrics.DetectionRate < budget.MinDetectionRate {
		gate.Failures = append(gate.Failures, GateFailure{Source: "detection", Detail: fmt.Sprintf("detection rate %.4f (%d/%d) is below %.4f", metrics.DetectionRate, metrics.DetectionNumerator, metrics.DetectionDenominator, budget.MinDetectionRate)})
	}
	if metrics.FalsePositiveDenominator == 0 {
		gate.Failures = append(gate.Failures, GateFailure{Source: "coverage", Detail: "no executed benign cases; false-positive rate is undefined"})
	} else if metrics.FalsePositiveRate > budget.MaxFalsePositiveRate {
		gate.Failures = append(gate.Failures, GateFailure{Source: "false_positive", Detail: fmt.Sprintf("false-positive rate %.4f (%d/%d) exceeds %.4f", metrics.FalsePositiveRate, metrics.FalsePositiveNumerator, metrics.FalsePositiveDenominator, budget.MaxFalsePositiveRate)})
	}
	if metrics.LatencyDenominator == 0 {
		gate.Failures = append(gate.Failures, GateFailure{Source: "latency", Detail: "no detected case has a latency sample"})
	} else {
		if metrics.AverageLatencyMs > budget.MaxAverageLatencyMs {
			gate.Failures = append(gate.Failures, GateFailure{Source: "latency", Detail: fmt.Sprintf("average latency %.3f ms over %d samples exceeds %.3f ms", metrics.AverageLatencyMs, metrics.LatencyDenominator, budget.MaxAverageLatencyMs)})
		}
		if metrics.P95LatencyMs > budget.MaxP95LatencyMs {
			gate.Failures = append(gate.Failures, GateFailure{Source: "latency", Detail: fmt.Sprintf("p95 latency %.3f ms over %d samples exceeds %.3f ms", metrics.P95LatencyMs, metrics.LatencyDenominator, budget.MaxP95LatencyMs)})
		}
	}
	gate.Failed = len(gate.Failures)
	if gate.Failed > 0 {
		gate.Status = "fail"
	}
	return gate
}
