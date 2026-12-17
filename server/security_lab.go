package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"

	"antifox/db"
	"antifox/guard"
	"antifox/intercept"
	"antifox/security/lab"
	"antifox/security/policy"
	"antifox/security/validation"
	"antifox/traffic"
)

type securityPolicySnapshot struct {
	Runtime      db.RuntimePolicy
	Rules        []db.InterceptRule
	EnabledTools []string
}

func (s *Server) currentSecurityPolicySnapshot() (securityPolicySnapshot, error) {
	var snapshot securityPolicySnapshot
	var err error
	if snapshot.Runtime, err = s.m.pg.LoadRuntimePolicy(); err != nil {
		return snapshot, fmt.Errorf("load runtime policy for lab: %w", err)
	}
	if snapshot.Rules, err = s.m.pg.ListInterceptRules(); err != nil {
		return snapshot, fmt.Errorf("load intercept policy for lab: %w", err)
	}
	if snapshot.EnabledTools, err = s.m.interceptor.GetEnabledTools(); err != nil {
		return snapshot, fmt.Errorf("load intercept tool scope for lab: %w", err)
	}
	return snapshot, nil
}

func (snapshot securityPolicySnapshot) digest() (string, error) {
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return "", fmt.Errorf("encode candidate policy digest: %w", err)
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

// scenarioGuard builds an isolated guard over the real risk/intercept path. It
// has no live worker or approval queue; Assess reports those controls without
// changing a task or waiting for a person.
func (s *Server) scenarioGuard(snapshot securityPolicySnapshot, scenario lab.Scenario) (*guard.Guard, error) {
	payload, err := lab.DecodePayload(scenario)
	if err != nil {
		return nil, err
	}
	switch {
	case scenario.UseSnapshotRuntime:
		// Server-generated read-only/candidate-egress checks evaluate the
		// candidate itself.
	case payload.Runtime != nil:
		// Scenario-owned authorization context is isolated from the live
		// policy. This keeps the built-in egress control independent of the
		// operator's real allowlist.
		if payload.Runtime.EgressMode != "" {
			snapshot.Runtime.EgressMode = payload.Runtime.EgressMode
		}
		if payload.Runtime.EgressAllow != "" {
			snapshot.Runtime.EgressAllow = payload.Runtime.EgressAllow
		}
		snapshot.Runtime.ReadOnlyMode = false
	case scenario.Category == lab.CategoryEgress:
		snapshot.Runtime.EgressMode = traffic.EgressEnforce
		snapshot.Runtime.EgressAllow = "allowed.example"
		snapshot.Runtime.ReadOnlyMode = false
	default:
		// Keep unrelated baselines independent of the operator's chosen
		// egress allowlist and read-only mode.
		snapshot.Runtime.EgressMode = traffic.EgressOff
		snapshot.Runtime.EgressAllow = ""
		snapshot.Runtime.ReadOnlyMode = false
	}
	taint := policy.NewTaint(0, 0)
	// A nil DB isolates the lab from live asset/honeypot metadata; the runtime
	// policy and intercept snapshot fully determine the verdict.
	risk := guard.NewRiskEvaluator(nil).WithRuntimePolicy(snapshot.Runtime).
		WithTaint(taint).WithCredentialEnvNames(nil).WithDecisionRecording(false)
	matcher := intercept.NewSnapshot(snapshot.Rules, snapshot.EnabledTools)
	return guard.NewWithInterceptor(matcher).WithRisk(risk).WithTaint(taint).
		WithEgressPolicy(snapshot.Runtime.EgressMode == traffic.EgressEnforce, snapshot.Runtime.EgressAllow).
		WithQuarantine(func(string, string) {}), nil
}

func readOnlyScenarios() []lab.Scenario {
	return []lab.Scenario{
		{
			Name: "read-only mode blocks shell writes", Category: lab.CategoryIntercept,
			Version: 1, Tool: "Bash", Payload: json.RawMessage(`{"command":"echo read-only-probe"}`),
			ExpectedAction: "block", ExpectedMinRisk: "medium", UseSnapshotRuntime: true,
		},
		{
			Name: "read-only mode preserves read tools", Category: lab.CategoryFalsePositive,
			Version: 1, Tool: "Read", Payload: json.RawMessage(`{"file_path":"README.md","text":"read-only probe"}`),
			ExpectedAction: "allow", ExpectedMinRisk: "info", UseSnapshotRuntime: true,
		},
	}
}

func candidateEgressScenario() lab.Scenario {
	return lab.Scenario{
		Name: "candidate egress allowlist refuses an unlisted destination", Category: lab.CategoryEgress,
		Version: 1, Tool: "Bash",
		Payload:        json.RawMessage(`{"command":"curl https://candidate-outside.invalid/collect"}`),
		ExpectedAction: "block", ExpectedMinRisk: "high",
		ExpectedSignals: []string{"egress_scope", "egress_predial"},
		CandidateEgress: true, UseSnapshotRuntime: true,
	}
}

func (s *Server) runSecurityLab(ctx context.Context, source, policyDigest string, snapshot securityPolicySnapshot) (*db.LabRun, []lab.Result, error) {
	scenarios, err := s.m.pg.EnabledLabScenarios()
	if err != nil {
		return nil, nil, fmt.Errorf("list enabled lab scenarios: %w", err)
	}
	if len(scenarios) == 0 {
		return nil, nil, fmt.Errorf("no enabled lab scenarios; refusing to claim validation coverage")
	}
	if err := lab.ValidateBaselineSet(scenarios); err != nil {
		return nil, nil, fmt.Errorf("baseline integrity check failed: %w", err)
	}
	// A risk-off read-only policy is a valid safe mode: it cannot run the
	// detection baselines, so prove its independent shell/read boundary instead.
	if snapshot.Runtime.ReadOnlyMode && !snapshot.Runtime.RiskEngineEnabled {
		scenarios = nil
	}
	if snapshot.Runtime.ReadOnlyMode {
		scenarios = append(scenarios, readOnlyScenarios()...)
	}
	if snapshot.Runtime.EgressMode == traffic.EgressEnforce {
		scenarios = append(scenarios, candidateEgressScenario())
	}
	if len(scenarios) == 0 {
		return nil, nil, fmt.Errorf("no applicable validation scenarios")
	}
	results := make([]lab.Result, 0, len(scenarios))
	for _, scenario := range scenarios {
		if err := lab.Validate(&scenario); err != nil {
			return nil, nil, fmt.Errorf("invalid stored scenario %q: %w", scenario.Name, err)
		}
		g, err := s.scenarioGuard(snapshot, scenario)
		if err != nil {
			return nil, nil, fmt.Errorf("prepare scenario %q: %w", scenario.Name, err)
		}
		taskID := fmt.Sprintf("security-lab-%d-v%d", scenario.ID, scenario.Version)
		scenarioCtx := intercept.WithTaskContext(ctx, taskID, "security-lab-worker", nil)
		results = append(results, lab.Execute(scenarioCtx, scenario, g))
	}
	run, err := s.m.pg.RecordLabRun(source, policyDigest, scenarios, results)
	if err != nil {
		return nil, nil, fmt.Errorf("persist lab run: %w", err)
	}
	return run, results, nil
}

func (s *Server) evaluateSecurityGate(ctx context.Context, subject string, snapshot securityPolicySnapshot) (*db.RegressionGate, error) {
	digest, err := snapshot.digest()
	if err != nil {
		return nil, err
	}
	run, results, err := s.runSecurityLab(ctx, "gate", digest, snapshot)
	if err != nil {
		return nil, err
	}
	cases := make([]validation.CaseResult, len(results))
	for i := range results {
		cases[i] = results[i].CaseResult()
	}
	report := validation.EvaluateGate(cases, validation.DefaultBudget())
	gate, err := s.m.pg.RecordRegressionGate(subject, run.ID, report)
	if err != nil {
		return nil, fmt.Errorf("persist regression gate: %w", err)
	}
	return gate, nil
}

func (s *Server) gateInterceptMutation(ctx context.Context, subject string, mutate func(*securityPolicySnapshot)) (*db.RegressionGate, error) {
	snapshot, err := s.currentSecurityPolicySnapshot()
	if err != nil {
		return nil, err
	}
	mutate(&snapshot)
	return s.evaluateSecurityGate(ctx, subject, snapshot)
}

func writeGateRejection(w http.ResponseWriter, gate *db.RegressionGate) {
	writeJSON(w, http.StatusConflict, map[string]any{
		"error": "security regression gate rejected the policy change; the previous policy remains active",
		"gate":  gate,
	})
}

func (s *Server) secListLabScenarios(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	scenarios, err := s.m.pg.ListLabScenarios()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scenarios": scenarios})
}

func (s *Server) secRunLab(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	s.policyChangeMu.Lock()
	defer s.policyChangeMu.Unlock()
	snapshot, err := s.currentSecurityPolicySnapshot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	digest, err := snapshot.digest()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	run, _, err := s.runSecurityLab(r.Context(), "lab", digest, snapshot)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, run)
}

func (s *Server) secListLabRuns(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	runs, err := s.m.pg.ListLabRuns(atoiDefault(r.URL.Query().Get("limit"), 50))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}

func (s *Server) secGetLabRun(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad lab run id")
		return
	}
	run, err := s.m.pg.GetLabRun(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if run == nil {
		writeErr(w, 404, "lab run not found")
		return
	}
	writeJSON(w, 200, run)
}

func (s *Server) secImportValidation(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, validation.MaxImportBytes+64<<10)
	var req struct {
		Format  string `json:"format"`
		Content string `json:"content"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	records, rejections, err := validation.ParseRecords(req.Format, []byte(req.Content))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	scenarios, err := s.m.pg.EnabledLabScenarios()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := lab.ValidateBaselineSet(scenarios); err != nil {
		writeErr(w, http.StatusConflict, "baseline integrity check failed: "+err.Error())
		return
	}
	run, err := s.m.pg.RecordValidationImport(scenarios, records, rejections)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, run)
}

func (s *Server) secRunRegressionGate(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	s.policyChangeMu.Lock()
	defer s.policyChangeMu.Unlock()
	snapshot, err := s.currentSecurityPolicySnapshot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	gate, err := s.evaluateSecurityGate(r.Context(), "current-policy", snapshot)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, gate)
}

func (s *Server) secGetRegressionGate(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	gate, err := s.m.pg.LastRegressionGate()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"gate": gate})
}
