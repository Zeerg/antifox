package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"antifox/security/lab"
	"antifox/security/validation"
)

const labScenarioColumns = `id,name,category,version,tool,payload,expected_action,expected_min_risk,expected_signals,builtin,enabled`

func scanLabScenario(row interface{ Scan(...any) error }) (lab.Scenario, error) {
	var scenario lab.Scenario
	var payload, signals []byte
	if err := row.Scan(&scenario.ID, &scenario.Name, &scenario.Category, &scenario.Version, &scenario.Tool,
		&payload, &scenario.ExpectedAction, &scenario.ExpectedMinRisk, &signals, &scenario.Builtin, &scenario.Enabled); err != nil {
		return scenario, err
	}
	scenario.Payload = json.RawMessage(payload)
	if err := json.Unmarshal(signals, &scenario.ExpectedSignals); err != nil {
		return scenario, fmt.Errorf("decode scenario %d expected signals: %w", scenario.ID, err)
	}
	if scenario.ExpectedSignals == nil {
		scenario.ExpectedSignals = []string{}
	}
	return scenario, nil
}

func (d *DB) listLabScenarios(enabledOnly bool) ([]lab.Scenario, error) {
	query := `SELECT ` + labScenarioColumns + ` FROM sec_lab_scenarios`
	if enabledOnly {
		query += ` WHERE enabled=true`
	}
	query += ` ORDER BY category,name,version,id`
	rows, err := d.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []lab.Scenario{}
	for rows.Next() {
		scenario, err := scanLabScenario(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, scenario)
	}
	return out, rows.Err()
}

func (d *DB) ListLabScenarios() ([]lab.Scenario, error) { return d.listLabScenarios(false) }
func (d *DB) EnabledLabScenarios() ([]lab.Scenario, error) {
	return d.listLabScenarios(true)
}

// LabResult is the persisted form of one lab or imported observation.
type LabResult struct {
	ID              int64           `json:"id"`
	RunID           int64           `json:"run_id"`
	ScenarioID      *int64          `json:"scenario_id"`
	ScenarioVersion int             `json:"scenario_version"`
	CaseName        string          `json:"case"`
	Expected        bool            `json:"expected"`
	Executed        bool            `json:"executed"`
	Observed        bool            `json:"observed"`
	Passed          bool            `json:"passed"`
	Status          string          `json:"status"`
	ObservedAction  string          `json:"observed_action"`
	ObservedRisk    string          `json:"observed_risk"`
	ObservedSignals json.RawMessage `json:"observed_signals"`
	AlertRef        string          `json:"alert_ref"`
	Severity        string          `json:"severity"`
	LatencyMs       float64         `json:"latency_ms"`
	Evidence        string          `json:"evidence"`
	Detail          string          `json:"detail"`
	CreatedAt       time.Time       `json:"created_at"`
}

// LabRun groups a fresh lab suite or an observed-result import.
type LabRun struct {
	ID           int64                        `json:"id"`
	Source       string                       `json:"source"`
	Status       string                       `json:"status"`
	PolicyDigest string                       `json:"policy_digest"`
	Report       validation.Report            `json:"report"`
	Results      []LabResult                  `json:"results,omitempty"`
	Rejections   []validation.RecordRejection `json:"rejections,omitempty"`
	CreatedAt    time.Time                    `json:"created_at"`
}

// RecordLabRun persists every result, including failures, as one transaction.
func (d *DB) RecordLabRun(source, policyDigest string, scenarios []lab.Scenario, results []lab.Result) (*LabRun, error) {
	if len(scenarios) == 0 || len(scenarios) != len(results) {
		return nil, fmt.Errorf("lab run requires one result for every scenario")
	}
	cases := make([]validation.CaseResult, len(results))
	status := "pass"
	for i := range results {
		cases[i] = results[i].CaseResult()
		if results[i].Status != "pass" {
			status = "fail"
		}
	}
	return d.recordValidationRun(source, policyDigest, status, scenarios, cases, results, nil)
}

// RecordValidationImport matches explicit case names to enabled baselines.
// Missing cases stay unexecuted and therefore cannot silently become observed
// negatives or inflate a detection denominator.
func (d *DB) RecordValidationImport(scenarios []lab.Scenario, records []validation.Record, rejections []validation.RecordRejection) (*LabRun, error) {
	if len(scenarios) == 0 {
		return nil, fmt.Errorf("validation import requires enabled scenarios")
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("validation import has no valid records")
	}
	byName := make(map[string]validation.Record, len(records))
	for _, record := range records {
		name := strings.TrimSpace(record.Case)
		if _, exists := byName[name]; exists {
			return nil, fmt.Errorf("duplicate observed result for case %q", name)
		}
		byName[name] = record
	}
	known := make(map[string]bool, len(scenarios))
	for _, scenario := range scenarios {
		known[scenario.Name] = true
	}
	for name := range byName {
		if !known[name] {
			return nil, fmt.Errorf("observed result names unknown or disabled case %q", name)
		}
	}
	cases := make([]validation.CaseResult, 0, len(scenarios))
	for _, scenario := range scenarios {
		expected := scenario.Category != lab.CategoryFalsePositive
		record, executed := byName[scenario.Name]
		result := validation.CaseResult{Case: scenario.Name, Expected: expected, Executed: executed, LatencyMs: -1}
		if executed {
			result.Observed = record.Observed
			result.Passed = expected == record.Observed
			result.AlertRef = record.AlertRef
			result.Severity = record.Severity
			result.Evidence = record.Evidence
			result.LatencyMs = record.LatencyMs
			if !result.Passed {
				result.Detail = fmt.Sprintf("expected detection=%t, observed=%t", expected, record.Observed)
			}
		} else {
			result.Detail = "no observed result imported"
		}
		cases = append(cases, result)
	}
	return d.recordValidationRun("import", "", "completed", scenarios, cases, nil, rejections)
}

func (d *DB) recordValidationRun(source, policyDigest, status string, scenarios []lab.Scenario, cases []validation.CaseResult, labResults []lab.Result, rejections []validation.RecordRejection) (*LabRun, error) {
	if len(scenarios) != len(cases) {
		return nil, fmt.Errorf("validation run scenario/result count mismatch")
	}
	report := validation.ComputeReport(cases)
	rawReport, err := json.Marshal(report)
	if err != nil {
		return nil, fmt.Errorf("encode validation report: %w", err)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin validation run: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	run := &LabRun{Source: source, Status: status, PolicyDigest: policyDigest, Report: report, Results: []LabResult{}, Rejections: rejections}
	if err := tx.QueryRow(`INSERT INTO sec_lab_runs(source,status,policy_digest,report) VALUES ($1,$2,$3,$4) RETURNING id,created_at`,
		source, status, policyDigest, rawReport).Scan(&run.ID, &run.CreatedAt); err != nil {
		return nil, fmt.Errorf("insert validation run: %w", err)
	}
	for i, scenario := range scenarios {
		caseResult := cases[i]
		var scenarioIDPtr *int64
		if scenario.ID > 0 {
			scenarioIDPtr = &scenario.ID
		}
		result := LabResult{
			RunID: run.ID, ScenarioID: scenarioIDPtr, ScenarioVersion: scenario.Version, CaseName: scenario.Name,
			Expected: caseResult.Expected, Executed: caseResult.Executed, Observed: caseResult.Observed, Passed: caseResult.Passed,
			ObservedSignals: json.RawMessage("[]"), AlertRef: caseResult.AlertRef, Severity: caseResult.Severity,
			LatencyMs: caseResult.LatencyMs, Evidence: caseResult.Evidence, Detail: caseResult.Detail,
		}
		if len(labResults) > 0 {
			observed := labResults[i]
			signals, err := json.Marshal(observed.ObservedSignals)
			if err != nil {
				return nil, fmt.Errorf("encode observed signals for %q: %w", scenario.Name, err)
			}
			result.Status = observed.Status
			result.ObservedAction = observed.ObservedAction
			result.ObservedRisk = observed.ObservedRisk
			result.ObservedSignals = signals
			result.Evidence = observed.Evidence
		} else if caseResult.Executed {
			result.Status = "observed"
		} else {
			result.Status = "missing"
		}
		var scenarioID any
		if scenario.ID > 0 {
			scenarioID = scenario.ID
		}
		if err := tx.QueryRow(`INSERT INTO sec_lab_results(
			run_id,scenario_id,scenario_version,case_name,expected_alert,executed,observed,passed,status,
			observed_action,observed_risk,observed_signals,alert_ref,severity,latency_ms,evidence,detail)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
			RETURNING id,created_at`, run.ID, scenarioID, scenario.Version, scenario.Name, caseResult.Expected,
			caseResult.Executed, caseResult.Observed, caseResult.Passed, result.Status, result.ObservedAction,
			result.ObservedRisk, result.ObservedSignals, result.AlertRef, result.Severity, result.LatencyMs,
			result.Evidence, result.Detail).Scan(&result.ID, &result.CreatedAt); err != nil {
			return nil, fmt.Errorf("insert validation result %q: %w", scenario.Name, err)
		}
		run.Results = append(run.Results, result)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit validation run: %w", err)
	}
	return run, nil
}

const labRunColumns = `id,source,status,policy_digest,report,created_at`

func scanLabRun(row interface{ Scan(...any) error }) (LabRun, error) {
	var run LabRun
	var rawReport []byte
	if err := row.Scan(&run.ID, &run.Source, &run.Status, &run.PolicyDigest, &rawReport, &run.CreatedAt); err != nil {
		return run, err
	}
	if err := json.Unmarshal(rawReport, &run.Report); err != nil {
		return run, fmt.Errorf("decode lab run %d report: %w", run.ID, err)
	}
	return run, nil
}

func (d *DB) GetLabRun(id int64) (*LabRun, error) {
	run, err := scanLabRun(d.QueryRow(`SELECT `+labRunColumns+` FROM sec_lab_runs WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rows, err := d.Query(`SELECT id,run_id,scenario_id,scenario_version,case_name,expected_alert,executed,observed,passed,status,
		observed_action,observed_risk,observed_signals,alert_ref,severity,latency_ms,evidence,detail,created_at
		FROM sec_lab_results WHERE run_id=$1 ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	run.Results = []LabResult{}
	for rows.Next() {
		var result LabResult
		var signals []byte
		if err := rows.Scan(&result.ID, &result.RunID, &result.ScenarioID, &result.ScenarioVersion, &result.CaseName,
			&result.Expected, &result.Executed, &result.Observed, &result.Passed, &result.Status, &result.ObservedAction,
			&result.ObservedRisk, &signals, &result.AlertRef, &result.Severity, &result.LatencyMs, &result.Evidence, &result.Detail, &result.CreatedAt); err != nil {
			return nil, err
		}
		result.ObservedSignals = signals
		run.Results = append(run.Results, result)
	}
	return &run, rows.Err()
}

func (d *DB) ListLabRuns(limit int) ([]LabRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`SELECT `+labRunColumns+` FROM sec_lab_runs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LabRun{}
	for rows.Next() {
		run, err := scanLabRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, run)
	}
	return out, rows.Err()
}

// RegressionGate is one pre-save candidate-policy decision.
type RegressionGate struct {
	ID        int64                    `json:"id"`
	RunID     int64                    `json:"run_id"`
	Subject   string                   `json:"subject"`
	Status    string                   `json:"status"`
	Total     int                      `json:"total"`
	Failed    int                      `json:"failed"`
	Failures  []validation.GateFailure `json:"failures"`
	Metrics   validation.Report        `json:"metrics"`
	Budget    validation.Budget        `json:"budget"`
	CreatedAt time.Time                `json:"created_at"`
}

func (d *DB) RecordRegressionGate(subject string, runID int64, report validation.GateReport) (*RegressionGate, error) {
	rawFailures, err := json.Marshal(report.Failures)
	if err != nil {
		return nil, err
	}
	rawReport, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	gate := &RegressionGate{RunID: runID, Subject: subject, Status: report.Status, Total: report.Total,
		Failed: report.Failed, Failures: report.Failures, Metrics: report.Metrics, Budget: report.Budget}
	if err := tx.QueryRow(`INSERT INTO sec_regression_gates(run_id,subject,status,total,failed,failures,report)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id,created_at`, runID, subject, report.Status, report.Total,
		report.Failed, rawFailures, rawReport).Scan(&gate.ID, &gate.CreatedAt); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE sec_lab_runs SET status=$2 WHERE id=$1`, runID, report.Status); err != nil {
		return nil, err
	}
	return gate, tx.Commit()
}

func (d *DB) LastRegressionGate() (*RegressionGate, error) {
	var gate RegressionGate
	var rawFailures, rawReport []byte
	err := d.QueryRow(`SELECT id,run_id,subject,status,total,failed,failures,report,created_at
		FROM sec_regression_gates ORDER BY id DESC LIMIT 1`).Scan(&gate.ID, &gate.RunID, &gate.Subject,
		&gate.Status, &gate.Total, &gate.Failed, &rawFailures, &rawReport, &gate.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(rawFailures, &gate.Failures); err != nil {
		return nil, err
	}
	var stored validation.GateReport
	if err := json.Unmarshal(rawReport, &stored); err != nil {
		return nil, err
	}
	gate.Metrics, gate.Budget = stored.Metrics, stored.Budget
	return &gate, nil
}

func (d *DB) seedLabScenarios() error {
	for _, scenario := range lab.BuiltinScenarios() {
		if err := lab.Validate(&scenario); err != nil {
			return fmt.Errorf("built-in lab scenario %q: %w", scenario.Name, err)
		}
		signals, err := json.Marshal(scenario.ExpectedSignals)
		if err != nil {
			return err
		}
		if _, err := d.Exec(`INSERT INTO sec_lab_scenarios(name,category,version,tool,payload,expected_action,expected_min_risk,expected_signals,builtin,enabled)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,true,true)
			ON CONFLICT(name,version) DO UPDATE SET category=EXCLUDED.category,tool=EXCLUDED.tool,payload=EXCLUDED.payload,
			expected_action=EXCLUDED.expected_action,expected_min_risk=EXCLUDED.expected_min_risk,expected_signals=EXCLUDED.expected_signals
			WHERE sec_lab_scenarios.builtin`, scenario.Name, scenario.Category, scenario.Version, scenario.Tool,
			scenario.Payload, scenario.ExpectedAction, scenario.ExpectedMinRisk, signals); err != nil {
			return fmt.Errorf("seed lab scenario %q: %w", scenario.Name, err)
		}
	}
	return nil
}
