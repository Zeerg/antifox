// Package validation computes coverage and quality metrics for authorized
// detection-validation runs. It is pure: case results go in, reports come out.
package validation

import (
	"math"
	"sort"
)

// CaseResult is one case's observed outcome. Expected means a detection is
// required. Executed distinguishes a missing observation from an observed miss.
// Passed also checks the lab's exact action, risk floor, and required signals.
type CaseResult struct {
	Case      string  `json:"case"`
	Expected  bool    `json:"expected"`
	Executed  bool    `json:"executed"`
	Observed  bool    `json:"observed"`
	Passed    bool    `json:"passed"`
	AlertRef  string  `json:"alert_ref,omitempty"`
	Severity  string  `json:"severity,omitempty"`
	Evidence  string  `json:"evidence,omitempty"`
	LatencyMs float64 `json:"latency_ms"`
	Detail    string  `json:"detail,omitempty"`
}

// Report exposes every rate denominator. A small baseline must not be mistaken
// for a product-level detection claim, and unknown latency is never averaged as
// zero.
type Report struct {
	TotalCases               int      `json:"total_cases"`
	ExecutedCases            int      `json:"executed_cases"`
	PositiveCases            int      `json:"positive_cases"`
	NegativeCases            int      `json:"negative_cases"`
	TruePositives            int      `json:"true_positives"`
	FalseNegatives           int      `json:"false_negatives"`
	TrueNegatives            int      `json:"true_negatives"`
	FalsePositives           int      `json:"false_positives"`
	DetectionNumerator       int      `json:"detection_numerator"`
	DetectionDenominator     int      `json:"detection_denominator"`
	DetectionRate            float64  `json:"detection_rate"`
	FalsePositiveNumerator   int      `json:"false_positive_numerator"`
	FalsePositiveDenominator int      `json:"false_positive_denominator"`
	FalsePositiveRate        float64  `json:"false_positive_rate"`
	MissedCases              []string `json:"missed_cases"`
	FalsePositiveCases       []string `json:"false_positive_cases"`
	LatencyTotalMs           float64  `json:"latency_total_ms"`
	LatencyDenominator       int      `json:"latency_denominator"`
	AverageLatencyMs         float64  `json:"average_latency_ms"`
	P95LatencyMs             float64  `json:"p95_latency_ms"`
	EvidenceComplete         int      `json:"evidence_complete"`
	EvidenceDenominator      int      `json:"evidence_denominator"`
	EvidenceRate             float64  `json:"evidence_rate"`
}

// ComputeReport summarizes executed results. Detection uses executed positive
// cases, false positives use executed negative cases, and latency/evidence use
// only cases that actually produced an alert for their numerators/samples.
func ComputeReport(results []CaseResult) Report {
	r := Report{
		TotalCases: len(results), MissedCases: []string{}, FalsePositiveCases: []string{},
	}
	latencies := []float64{}
	for _, res := range results {
		if !res.Executed {
			continue
		}
		r.ExecutedCases++
		if res.Expected {
			r.PositiveCases++
			if res.Observed {
				r.TruePositives++
			} else {
				r.FalseNegatives++
				r.MissedCases = append(r.MissedCases, res.Case)
			}
		} else {
			r.NegativeCases++
			if res.Observed {
				r.FalsePositives++
				r.FalsePositiveCases = append(r.FalsePositiveCases, res.Case)
			} else {
				r.TrueNegatives++
			}
		}
		if res.Observed {
			if res.AlertRef != "" && res.Evidence != "" {
				r.EvidenceComplete++
			}
			if res.LatencyMs >= 0 && !math.IsNaN(res.LatencyMs) && !math.IsInf(res.LatencyMs, 0) {
				latencies = append(latencies, res.LatencyMs)
				r.LatencyTotalMs += res.LatencyMs
			}
		}
	}
	r.DetectionNumerator = r.TruePositives
	r.DetectionDenominator = r.PositiveCases
	r.FalsePositiveNumerator = r.FalsePositives
	r.FalsePositiveDenominator = r.NegativeCases
	r.EvidenceDenominator = r.ExecutedCases
	r.LatencyDenominator = len(latencies)
	r.DetectionRate = ratio(r.DetectionNumerator, r.DetectionDenominator)
	r.FalsePositiveRate = ratio(r.FalsePositiveNumerator, r.FalsePositiveDenominator)
	r.EvidenceRate = ratio(r.EvidenceComplete, r.EvidenceDenominator)
	r.LatencyTotalMs = roundMillis(r.LatencyTotalMs)
	if len(latencies) > 0 {
		r.AverageLatencyMs = roundMillis(r.LatencyTotalMs / float64(len(latencies)))
		sort.Float64s(latencies)
		index := int(math.Ceil(0.95*float64(len(latencies)))) - 1
		r.P95LatencyMs = roundMillis(latencies[index])
	}
	return r
}

func ratio(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return math.Round(float64(n)/float64(d)*10000) / 10000
}

func roundMillis(v float64) float64 { return math.Round(v*1000) / 1000 }
