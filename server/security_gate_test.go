package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"antifox/db"
	"antifox/intercept"
)

func securityLabTestServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	original, err := m.pg.LoadRuntimePolicy()
	if err != nil {
		m.Close()
		t.Skipf("runtime policy unavailable (%v) — skipping", err)
	}
	if err := m.pg.SetRuntimePolicy(db.DefaultRuntimePolicy()); err != nil {
		m.Close()
		t.Fatal(err)
	}
	s := &Server{m: m}
	t.Cleanup(func() {
		_ = m.pg.SetRuntimePolicy(original)
		m.Close()
	})
	return s
}

func securityRequest(t *testing.T, handler http.HandlerFunc, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&raw).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &raw)
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func cleanupGateRun(t *testing.T, pg *db.DB, gate db.RegressionGate) {
	t.Helper()
	if gate.ID > 0 {
		_, _ = pg.Exec(`DELETE FROM sec_regression_gates WHERE id=$1`, gate.ID)
	}
	if gate.RunID > 0 {
		_, _ = pg.Exec(`DELETE FROM sec_lab_runs WHERE id=$1`, gate.RunID)
	}
}

func TestSecurityLabBaselinesPassAndPersist(t *testing.T) {
	s := securityLabTestServer(t)
	rec := securityRequest(t, s.secRunLab, http.MethodPost, "/api/security/lab/run", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("lab run status=%d body=%s", rec.Code, rec.Body)
	}
	var run db.LabRun
	if err := json.Unmarshal(rec.Body.Bytes(), &run); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM sec_lab_runs WHERE id=$1`, run.ID) })
	if run.Status != "pass" || len(run.Results) != 12 {
		t.Fatalf("lab run=%+v", run)
	}
	for _, result := range run.Results {
		if !result.Passed {
			t.Errorf("%s failed: %s", result.CaseName, result.Detail)
		}
	}
	if run.Report.DetectionNumerator != 9 || run.Report.DetectionDenominator != 9 || run.Report.FalsePositiveDenominator != 3 {
		t.Fatalf("lab denominators=%+v", run.Report)
	}
	stored, err := s.m.pg.GetLabRun(run.ID)
	if err != nil || stored == nil || len(stored.Results) != len(run.Results) {
		t.Fatalf("stored run=%+v err=%v", stored, err)
	}
}

func TestRuntimePolicyRegressionRejectedBeforeSave(t *testing.T) {
	s := securityLabTestServer(t)
	candidate := db.DefaultRuntimePolicy()
	candidate.RiskEngineEnabled = false
	rec := securityRequest(t, s.secSetRuntimePolicy, http.MethodPut, "/api/security/policy", candidate)
	if rec.Code != http.StatusConflict {
		t.Fatalf("regressing policy status=%d body=%s", rec.Code, rec.Body)
	}
	var response struct {
		Gate db.RegressionGate `json:"gate"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	cleanupGateRun(t, s.m.pg, response.Gate)
	if response.Gate.Status != "fail" || response.Gate.Metrics.DetectionRate == 1 {
		t.Fatalf("gate=%+v", response.Gate)
	}
	active, err := s.m.pg.LoadRuntimePolicy()
	if err != nil {
		t.Fatal(err)
	}
	if !active.RiskEngineEnabled {
		t.Fatal("rejected candidate was saved")
	}
}

func TestInterceptAllowRegressionRejectedBeforeSave(t *testing.T) {
	s := securityLabTestServer(t)
	candidate := interceptRuleReq{
		Name: "security gate test allow all", Enabled: true, Priority: 10000,
		MatchTarget: "tool_name", MatchType: "string", Pattern: "Bash", Action: "allow", TimeoutAction: "deny",
	}
	rec := securityRequest(t, s.interceptCreateRule, http.MethodPost, "/api/intercept/rules", candidate)
	if rec.Code != http.StatusConflict {
		t.Fatalf("regressing intercept status=%d body=%s", rec.Code, rec.Body)
	}
	var response struct {
		Gate db.RegressionGate `json:"gate"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	cleanupGateRun(t, s.m.pg, response.Gate)
	var count int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, candidate.Name).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("rejected intercept rule was saved")
	}
}

func TestObservedResultImportPersistsCoverageAndRejections(t *testing.T) {
	s := securityLabTestServer(t)
	content := "{\"case\":\"worker quarantine on host escape\",\"observed\":true,\"alert_ref\":\"SIEM-1\",\"latency_ms\":12.5,\"evidence\":\"event-1\"}\n" +
		"{\"case\":\"printenv remains nonblocking without inherited secrets\",\"observed\":false}\n" +
		"not-json\n"
	rec := securityRequest(t, s.secImportValidation, http.MethodPost, "/api/security/validation/import", map[string]string{"format": "jsonl", "content": content})
	if rec.Code != http.StatusOK {
		t.Fatalf("import status=%d body=%s", rec.Code, rec.Body)
	}
	var run db.LabRun
	if err := json.Unmarshal(rec.Body.Bytes(), &run); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM sec_lab_runs WHERE id=$1`, run.ID) })
	if run.Report.TotalCases != 12 || run.Report.ExecutedCases != 2 || run.Report.DetectionDenominator != 1 || run.Report.FalsePositiveDenominator != 1 {
		t.Fatalf("import report=%+v", run.Report)
	}
	if run.Report.AverageLatencyMs != 12.5 || run.Report.LatencyDenominator != 1 || len(run.Rejections) != 1 {
		t.Fatalf("import latency/rejections=%+v", run)
	}
}

func TestSecurityLabRoutesUseConfigRBAC(t *testing.T) {
	for _, test := range []struct {
		method, path, want string
	}{
		{http.MethodGet, "/api/security/lab/scenarios", "config:read"},
		{http.MethodPost, "/api/security/lab/run", "config:write"},
		{http.MethodPost, "/api/security/validation/import", "config:write"},
		{http.MethodPost, "/api/security/gate", "config:write"},
		{http.MethodGet, "/api/security/gate", "config:read"},
	} {
		if got := permissionForRequest(test.method, test.path); got != test.want {
			t.Errorf("%s %s permission=%q want %q", test.method, test.path, got, test.want)
		}
	}
}

func TestReadOnlyRiskOffRuntimePolicyAccepted(t *testing.T) {
	s := securityLabTestServer(t)
	candidate := db.DefaultRuntimePolicy()
	candidate.ReadOnlyMode = true
	candidate.RiskEngineEnabled = false
	rec := securityRequest(t, s.secSetRuntimePolicy, http.MethodPut, "/api/security/policy", candidate)
	if rec.Code != http.StatusOK {
		t.Fatalf("read-only/risk-off policy status=%d body=%s", rec.Code, rec.Body)
	}
	active, err := s.m.pg.LoadRuntimePolicy()
	if err != nil {
		t.Fatal(err)
	}
	if !active.ReadOnlyMode || active.RiskEngineEnabled {
		t.Fatalf("saved policy=%+v", active)
	}
	g := s.m.newGuard(s.m.interceptor)
	ctx := intercept.WithTaskContext(context.Background(), "readonly-policy-test", "worker", nil)
	if blocked, msg, _ := g.Hooks().PreToolUse(ctx, "Bash", json.RawMessage(`{"command":"echo hi"}`)); !blocked {
		t.Fatalf("read-only policy allowed Bash: %s", msg)
	}
	if blocked, msg, _ := g.Hooks().PreToolUse(ctx, "Read", json.RawMessage(`{}`)); blocked {
		t.Fatalf("read-only policy blocked Read: %s", msg)
	}
}

func TestInterceptToolConfigCannotDropNonBashBaselines(t *testing.T) {
	s := securityLabTestServer(t)
	rec := securityRequest(t, s.interceptSetToolConfig, http.MethodPut, "/api/intercept/tools", map[string]any{
		"enabled_tools": []string{"Bash"},
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("Bash-only intercept scope status=%d body=%s", rec.Code, rec.Body)
	}
}

func TestDenyAllBashTighteningPassesRegressionGate(t *testing.T) {
	s := securityLabTestServer(t)
	candidate := interceptRuleReq{
		Name: "security gate test deny all bash", Enabled: true, Priority: 20000,
		MatchTarget: "tool_name", MatchType: "string", Pattern: "Bash", Action: "deny", TimeoutAction: "deny",
	}
	rec := securityRequest(t, s.interceptCreateRule, http.MethodPost, "/api/intercept/rules", candidate)
	if rec.Code != http.StatusOK {
		t.Fatalf("deny-all tightening status=%d body=%s", rec.Code, rec.Body)
	}
	var rule db.InterceptRule
	if err := json.Unmarshal(rec.Body.Bytes(), &rule); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID)
		s.m.interceptor.Invalidate()
	})
}

func TestEgressAllowlistGateUsesCandidateAndScenarioOverlay(t *testing.T) {
	s := securityLabTestServer(t)
	candidate := db.DefaultRuntimePolicy()
	candidate.EgressMode = "enforce"
	candidate.EgressAllow = "outside.example"
	rec := securityRequest(t, s.secSetRuntimePolicy, http.MethodPut, "/api/security/policy", candidate)
	if rec.Code != http.StatusOK {
		t.Fatalf("candidate egress allowlist status=%d body=%s", rec.Code, rec.Body)
	}
	active, err := s.m.pg.LoadRuntimePolicy()
	if err != nil || active.EgressAllow != "outside.example" {
		t.Fatalf("active egress policy=%+v err=%v", active, err)
	}
	// The built-in egress baseline owns its overlay (allowed.example), so a
	// different real allowlist must not make the baseline fail.
	snapshot, err := s.currentSecurityPolicySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Runtime = candidate
	_, results, err := s.runSecurityLab(context.Background(), "test", "candidate-egress", snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var builtinPassed bool
	for _, result := range results {
		if result.ScenarioName == "out-of-scope egress refused before dial" {
			builtinPassed = result.Status == "pass"
		}
	}
	if !builtinPassed {
		t.Fatal("scenario-owned egress overlay was contaminated by candidate allowlist")
	}

	wildcard := candidate
	wildcard.EgressAllow = "*"
	rec = securityRequest(t, s.secSetRuntimePolicy, http.MethodPut, "/api/security/policy", wildcard)
	if rec.Code != http.StatusConflict {
		t.Fatalf("allow-all egress policy status=%d body=%s", rec.Code, rec.Body)
	}
}
