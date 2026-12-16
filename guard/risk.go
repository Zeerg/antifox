package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"

	"antifox/db"
	"antifox/intercept"
	"antifox/security/audit"
	"antifox/security/policy"
)

// RiskEvaluator loads live policy, enriches tool calls with task taint and
// structured honeypot observations, and persists explainable decisions.
type RiskEvaluator struct {
	db                 *db.DB
	taint              *policy.Taint
	events             *audit.Recorder
	runtimePolicy      *db.RuntimePolicy
	credentialEnvNames []string
	credentialEnvSet   bool
	recordDecisions    bool
}

func NewRiskEvaluator(d *db.DB) *RiskEvaluator { return &RiskEvaluator{db: d, recordDecisions: true} }

func (r *RiskEvaluator) WithTaint(t *policy.Taint) *RiskEvaluator {
	r.taint = t
	return r
}

func (r *RiskEvaluator) WithAudit(events *audit.Recorder) *RiskEvaluator {
	r.events = events
	return r
}

// WithRuntimePolicy evaluates a candidate without saving it. This is used by
// the regression gate; normal runtime evaluators continue loading live policy.
func (r *RiskEvaluator) WithRuntimePolicy(p db.RuntimePolicy) *RiskEvaluator {
	r.runtimePolicy = &p
	return r
}

// WithCredentialEnvNames makes environment exposure deterministic in the lab.
// Only names are accepted; secret values are neither needed nor retained.
func (r *RiskEvaluator) WithCredentialEnvNames(names []string) *RiskEvaluator {
	r.credentialEnvNames = append([]string(nil), names...)
	r.credentialEnvSet = true
	return r
}

func (r *RiskEvaluator) WithDecisionRecording(enabled bool) *RiskEvaluator {
	r.recordDecisions = enabled
	return r
}

func taskContext(ctx context.Context) (taskID, agentName string) {
	return intercept.TaskInfo(ctx)
}

// Assess returns nil only when no evaluator is wired or risk is explicitly off.
func (r *RiskEvaluator) Assess(ctx context.Context, tool string, input []byte) *policy.Assessment {
	if r == nil || r.db == nil && r.runtimePolicy == nil {
		return nil
	}
	pol := db.DefaultRuntimePolicy()
	var err error
	if r.runtimePolicy != nil {
		pol = *r.runtimePolicy
	} else {
		pol, err = r.db.LoadRuntimePolicy()
	}
	if err != nil {
		a := policy.Assess(policy.Input{Tool: tool, AssessmentError: "runtime policy load failed closed: " + err.Error()})
		r.record(ctx, tool, input, &a)
		return &a
	}
	if !pol.RiskEngineEnabled {
		if !pol.ReadOnlyMode || isReadOnlyTool(tool) {
			return nil
		}
		a := policy.Assess(policy.Input{
			Tool:      tool,
			ToolDrift: "read-only mode forbids shell, write, unknown, MCP, and custom tools",
		})
		r.record(ctx, tool, input, &a)
		return &a
	}
	cmd, targets := callSurface(tool, input)
	if isWorkspaceWriteTool(tool) {
		// File contents are data, not a shell command. Assess the destination
		// path so a test fixture mentioning /etc/passwd is not treated as a
		// credential-store write, while an actual write to that path still is.
		cmd, targets = workspaceWriteSurface(input)
	}
	credentialEnvNames := r.credentialEnvNames
	if !r.credentialEnvSet {
		credentialEnvNames = policy.SecretEnvNamesIn(os.Environ())
	}
	in := policy.Input{Tool: tool, Command: cmd, Targets: targets, CredentialEnvNames: credentialEnvNames}
	if taskID, _ := taskContext(ctx); taskID != "" && r.taint != nil {
		in.UntrustedOutput, _ = r.taint.Active(taskID)
	}
	if pol.ReadOnlyMode && !isReadOnlyTool(tool) {
		in.ToolDrift = "read-only mode forbids shell, write, unknown, MCP, and custom tools"
	}
	if len(targets) > 0 && r.db != nil && r.db.DB != nil {
		assessment, lookupErr := r.matchHoneypots(targets)
		if lookupErr != nil {
			log.Printf("[guard] honeypot lookup failed: %v", lookupErr)
			if pol.FailClosed {
				in.AssessmentError = "honeypot assessment lookup failed closed: " + lookupErr.Error()
			}
		} else {
			in.Honeypot = assessment
		}
	}
	a := policy.Assess(in)
	r.record(ctx, tool, input, &a)
	return &a
}

func (r *RiskEvaluator) matchHoneypots(targets []string) (*policy.Assessment, error) {
	set, err := r.db.HoneypotAssessments()
	if err != nil {
		return nil, err
	}
	for _, target := range targets {
		for _, candidate := range []string{target, hostOf(target)} {
			if metadata, ok := set[strings.ToLower(strings.TrimSpace(candidate))]; ok {
				a := metadata.Assessment()
				return &a, nil
			}
		}
	}
	return nil, nil
}

func (r *RiskEvaluator) record(ctx context.Context, tool string, input []byte, a *policy.Assessment) {
	if r == nil || !r.recordDecisions || r.db == nil || r.db.DB == nil {
		return
	}
	signals, _ := json.Marshal(a.Signals)
	taskID, agentName := taskContext(ctx)
	sum := sha256.Sum256(input)
	digest := hex.EncodeToString(sum[:])
	if _, err := r.db.RecordPolicyDecision(db.PolicyDecision{TaskID: taskID, AgentName: agentName, ToolName: tool,
		RiskLevel: a.Level.String(), Confidence: a.Confidence, Decision: a.Recommended, Reason: a.Reason,
		Signals: signals, InputDigest: digest, PolicyVersion: a.PolicyVersion}); err != nil {
		log.Printf("[guard] failed to record %s policy decision for %s: %v", a.Recommended, tool, err)
	}
	if r.events == nil {
		return
	}
	severity := audit.Severity(a.Level.String())
	if !severity.Valid() {
		severity = audit.SeverityInfo
	}
	signalIDs := make([]string, 0, len(a.Signals))
	for _, signal := range a.Signals {
		signalIDs = append(signalIDs, signal.ID)
	}
	r.events.Emit(ctx, &audit.Event{
		TaskID: taskID, Agent: agentName, Type: audit.TypePolicyVerdict, Severity: severity,
		Attributes: map[string]any{
			"source": "risk_evaluator", "tool": tool, "decision": a.Recommended,
			"risk_level": a.Level.String(), "confidence": a.Confidence, "reason": a.Reason,
			"signals": signalIDs, "input_digest": digest, "policy_version": a.PolicyVersion,
		},
	})
}

// callSurface extracts shell text and target hosts/URLs without interpreting
// target-provided instructions as commands.
func callSurface(tool string, input []byte) (string, []string) {
	var values map[string]any
	if err := json.Unmarshal(input, &values); err != nil {
		return "", nil
	}
	var cmd string
	for _, key := range []string{"command", "text", "content", "new_string"} {
		if value, ok := values[key].(string); ok && value != "" {
			cmd = value
			break
		}
	}
	var targets []string
	if value, ok := values["url"].(string); ok && value != "" {
		targets = append(targets, value, hostOf(value))
	}
	if cmd != "" {
		targets = append(targets, urlPattern.FindAllString(cmd, 8)...)
		targets = append(targets, hostPattern.FindAllString(cmd, 8)...)
	}
	return cmd, dedupe(targets)
}

var (
	urlPattern  = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)
	hostPattern = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}\b|\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

func workspaceWriteSurface(input []byte) (string, []string) {
	var values map[string]any
	if err := json.Unmarshal(input, &values); err != nil {
		return "", nil
	}
	for _, key := range []string{"file_path", "path", "notebook_path"} {
		if value, ok := values[key].(string); ok && value != "" {
			return value, nil
		}
	}
	return "", nil
}

func hostOf(raw string) string {
	raw = strings.TrimSpace(raw)
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return strings.ToLower(strings.Trim(host, "[]"))
	}
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	return strings.ToLower(strings.Trim(strings.TrimSpace(raw), "[]"))
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, value := range in {
		value = strings.TrimSpace(value)
		if value == "" || seen[strings.ToLower(value)] {
			continue
		}
		seen[strings.ToLower(value)] = true
		out = append(out, value)
	}
	return out
}
