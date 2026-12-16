// Package guard implements the pre-execution safety boundary: explainable risk
// dispositions, scope-aware egress checks, intercept rules, task taint, and audit.
package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"antifox/engine/hook"
	"antifox/engine/toolidentity"
	"antifox/intercept"
	"antifox/security/audit"
	"antifox/security/lab"
	"antifox/security/policy"
)

// AuditEntry records one gated call with its explainable risk context.
type AuditEntry struct {
	TS            int64           `json:"ts"`
	Tool          string          `json:"tool"`
	Action        string          `json:"action"` // allow|block|taint
	Disposition   string          `json:"disposition,omitempty"`
	Reason        string          `json:"reason,omitempty"`
	Command       string          `json:"command,omitempty"`
	RiskLevel     string          `json:"risk_level,omitempty"`
	Confidence    float64         `json:"confidence,omitempty"`
	Signals       []policy.Signal `json:"signals,omitempty"`
	PolicyVersion string          `json:"policy_version,omitempty"`
}

type guardEgressPolicy struct {
	enforce bool
	allow   string
	matcher *policy.ScopeMatcher
}

// Guard enforces policy through agent-core hooks.
type Guard struct {
	mu            sync.Mutex
	audit         []AuditEntry
	attrib        map[string]int
	reg           *hook.Registry
	interceptor   toolInterceptor
	risk          RiskAssessor
	events        *audit.Recorder
	taint         *policy.Taint
	onQuarantine  func(taskID, reason string)
	egress        atomic.Pointer[guardEgressPolicy]
	egressPolicyF func() (enforce bool, allow string, err error)
}

type toolInterceptor interface {
	IsToolEnabled(name string) bool
	Match(toolName string, input []byte) (intercept.Decision, bool)
	HandleAsk(ctx context.Context, convID int64, dec intercept.Decision, toolName string, input []byte) bool
}

type assessmentContextKey struct{}

type assessmentState struct {
	assessment         *policy.Assessment
	quarantineCallback bool
	egressPreDial      bool
	interceptDeny      bool
}

func assessmentStateFrom(ctx context.Context) *assessmentState {
	state, _ := ctx.Value(assessmentContextKey{}).(*assessmentState)
	return state
}

func New() *Guard { return newGuard(nil) }
func NewWithInterceptor(ic *intercept.Interceptor) *Guard {
	if ic == nil {
		return newGuard(nil)
	}
	return newGuard(ic)
}

func newGuard(ic toolInterceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic, taint: policy.NewTaint(0, 0)}
	g.WithEgressPolicy(false, "")
	g.reg = hook.NewRegistry().On(hook.PreToolUse, g.preToolUse).On(hook.PostToolUse, g.postToolUse)
	return g
}

// RiskAssessor keeps guard tests independent of the database.
type RiskAssessor interface {
	Assess(ctx context.Context, tool string, input []byte) *policy.Assessment
}

func (g *Guard) WithRisk(r RiskAssessor) *Guard { g.risk = r; return g }

// WithAudit wires durable behavior events without changing the legacy in-memory audit ring.
func (g *Guard) WithAudit(events *audit.Recorder) *Guard { g.events = events; return g }

func (g *Guard) WithQuarantine(fn func(taskID, reason string)) *Guard {
	g.onQuarantine = fn
	return g
}
func (g *Guard) WithTaint(t *policy.Taint) *Guard {
	if t != nil {
		g.taint = t
	}
	return g
}

// WithEgressPolicy installs a static policy. Invalid allowlists deny all hosts.
func (g *Guard) WithEgressPolicy(enforce bool, allow string) *Guard {
	matcher, _ := policy.ParseScopeAllowlist(allow)
	g.egress.Store(&guardEgressPolicy{enforce: enforce, allow: allow, matcher: matcher})
	return g
}

// WithEgressPolicyFunc re-reads policy for every call. Load errors fail closed
// for network operations without disabling unrelated local read-only work.
func (g *Guard) WithEgressPolicyFunc(fn func() (bool, string, error)) *Guard {
	g.egressPolicyF = fn
	return g
}

func (g *Guard) currentEgress() *guardEgressPolicy {
	if g.egressPolicyF != nil {
		enforce, allow, err := g.egressPolicyF()
		if err != nil {
			matcher, _ := policy.ParseScopeAllowlist("")
			return &guardEgressPolicy{enforce: true, matcher: matcher}
		}
		matcher, _ := policy.ParseScopeAllowlist(allow)
		return &guardEgressPolicy{enforce: enforce, allow: allow, matcher: matcher}
	}
	return g.egress.Load()
}

func (g *Guard) Hooks() *hook.Registry { return g.reg }

// Assess evaluates the same pre-execution path as Hooks().PreToolUse without
// executing a tool, creating an approval request, or waiting for a human. Risk
// pauses and intercept asks are returned as pause observations. Quarantine
// callbacks still run so a lab can prove its worker-quarantine wiring.
func (g *Guard) Assess(ctx context.Context, tool string, input []byte) lab.Observation {
	state := &assessmentState{}
	ctx = context.WithValue(ctx, assessmentContextKey{}, state)
	result := g.preToolUse(ctx, hook.Event{ToolName: tool, Input: input})
	observation := lab.Observation{Action: policy.ActionAllow, Risk: policy.LevelInfo.String(), Signals: []string{}, Evidence: result.Message}
	if state.assessment != nil {
		observation.Action = state.assessment.Recommended
		observation.Risk = state.assessment.Level.String()
		for _, signal := range state.assessment.Signals {
			observation.Signals = append(observation.Signals, signal.ID)
		}
		if observation.Evidence == "" {
			observation.Evidence = state.assessment.Reason
		}
	}
	switch result.Decision {
	case "block":
		if state.assessment == nil || state.assessment.Recommended != policy.ActionQuarantine && state.assessment.Recommended != policy.ActionBlock {
			observation.Action = policy.ActionBlock
		}
	case "pause":
		observation.Action = policy.ActionPause
	}
	if state.quarantineCallback {
		observation.Signals = append(observation.Signals, "worker_quarantine")
	}
	if state.egressPreDial {
		observation.Signals = append(observation.Signals, "egress_predial")
	}
	if state.interceptDeny {
		observation.Signals = append(observation.Signals, "intercept_deny")
	}
	observation.Signals = dedupeSignals(observation.Signals)
	return observation
}

// SeedResult exposes the real PostToolUse content scan for a lab setup step.
// The supplied result is data only and is never executed.
func (g *Guard) SeedResult(ctx context.Context, tool string, input, result []byte) {
	g.postToolUse(ctx, hook.Event{ToolName: tool, Input: input, Result: result})
}

func dedupeSignals(signals []string) []string {
	seen := make(map[string]bool, len(signals))
	out := make([]string, 0, len(signals))
	for _, signal := range signals {
		if signal == "" || seen[signal] {
			continue
		}
		seen[signal] = true
		out = append(out, signal)
	}
	return out
}

func controlAssessment(action string, level policy.RiskLevel, id, title, evidence string) *policy.Assessment {
	return &policy.Assessment{
		Level: level, LevelName: level.String(), Confidence: 1, Recommended: action, Blocked: action == policy.ActionBlock || action == policy.ActionQuarantine,
		PolicyVersion: policy.DefaultPolicyVersion, Reason: title + ": " + evidence,
		Signals: []policy.Signal{{ID: id, Title: title, Level: level, LevelName: level.String(), Weight: 1, Evidence: evidence}},
	}
}

var (
	reDestructive = regexp.MustCompile(`(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`)
	reExfil       = regexp.MustCompile(`(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`)
)

// canonicalGuardTool maps tool dispatch aliases back to the official tool
// before safety, read-only, risk, and intercept decisions. Alias tolerance must
// never create a less-restricted execution path.
func canonicalGuardTool(tool string) string {
	return toolidentity.Canonical(tool)
}

func shellCommand(tool string, input []byte) string {
	var cmd string
	switch tool {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(input, &in)
		cmd = in.Text
	}
	return cmd
}

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) (result hook.Result) {
	ev.ToolName = canonicalGuardTool(ev.ToolName)
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	cmd := shellCommand(ev.ToolName, ev.Input)
	g.emitEvent(ctx, audit.TypeToolRequested, audit.SeverityInfo, ev.ToolName, map[string]any{
		"command": cmd, "input_digest": digestBytes(ev.Input),
	})
	defer func() {
		typ, severity, action := audit.TypeToolAllowed, audit.SeverityInfo, "allow"
		if result.Decision == "block" {
			typ, severity, action = audit.TypeToolBlocked, audit.SeverityMedium, "block"
		}
		attrs := map[string]any{"reason": result.Message, "source": "guard", "decision": action}
		g.emitEvent(ctx, typ, severity, ev.ToolName, attrs)
		g.emitEvent(ctx, audit.TypePolicyVerdict, severity, ev.ToolName, attrs)
	}()
	if pol := g.currentEgress(); pol != nil && pol.enforce && !pol.matcher.AllowsAll() {
		if reason := egressRefusal(ev.ToolName, ev.Input, cmd, pol.matcher); reason != "" {
			assessment := controlAssessment(policy.ActionBlock, policy.LevelHigh, "egress_scope", "destination outside authorized egress allowlist", reason)
			if state := assessmentStateFrom(ctx); state != nil {
				state.assessment = assessment
				state.egressPreDial = true
			}
			return g.blockAssessment(ev.ToolName, assessment, platformBlockMessage(reason), cmd)
		}
	}
	if isShellTool(ev.ToolName) && strings.TrimSpace(cmd) != "" {
		if reDestructive.MatchString(cmd) {
			return g.block(ev.ToolName, platformBlockMessage("destructive command rejected; human review is required"), cmd)
		}
		if reExfil.MatchString(cmd) {
			return g.block(ev.ToolName, platformBlockMessage("suspected data-exfiltration pipeline rejected"), cmd)
		}
	}
	res, terminal, risk := g.assessRisk(ctx, ev)
	if terminal {
		return res
	}
	// Risk approval is not the final authorization decision. Configured
	// allow/deny/ask rules still run and can deny the call.
	res = g.applyIntercept(ctx, ev)
	if res.Decision == "block" || res.Decision == "pause" {
		return res
	}
	g.recordAssessmentCommand(ev.ToolName, "allow", risk.assessment, risk.auditReason, cmd)
	return res
}

func (g *Guard) emitEvent(ctx context.Context, typ audit.EventType, severity audit.Severity, tool string, attrs map[string]any) {
	if g.events == nil {
		return
	}
	if attrs == nil {
		attrs = map[string]any{}
	}
	attrs["tool"] = tool
	taskID, agentName := taskContext(ctx)
	g.events.Emit(ctx, &audit.Event{
		TaskID: taskID, Agent: agentName, Type: typ, Severity: severity, Attributes: attrs,
	})
}

func digestBytes(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func isShellTool(tool string) bool {
	return tool == "Bash" || tool == "shell_open" || tool == "shell_send"
}

// workspaceWriteTools mutate the local agent workspace, not the target. Under
// taint they are equivalent to shell redirection (which is already allowed);
// read-only mode still blocks them through tool_drift.
var workspaceWriteTools = map[string]bool{
	"write": true, "edit": true, "multiedit": true, "notebookedit": true,
}

func isWorkspaceWriteTool(tool string) bool {
	return workspaceWriteTools[strings.ToLower(strings.TrimSpace(tool))]
}

// agentStateWriteTools mutate planning or worker-control state, not the target.
// Worker tool calls remain guarded independently, so these control operations
// can stay available under taint without creating an unguarded execution path.
var agentStateWriteTools = map[string]bool{
	"todowrite": true, "steer_work": true, "kill_work": true, "pause_task": true,
}

func isAgentStateWriteTool(tool string) bool {
	return agentStateWriteTools[strings.ToLower(strings.TrimSpace(tool))]
}

// readOnlyTools is an exact allowlist. Prefix conventions are intentionally not
// accepted: an unknown MCP/custom tool named get_* may still have side effects.
var readOnlyTools = map[string]bool{
	"Read": true, "LS": true, "Glob": true, "Grep": true, "WebFetch": true, "WebSearch": true, "web_search": true,
	"list_assets": true, "list_findings": true, "list_facts": true, "list_companies": true,
	"list_goals": true, "list_worker_traces": true, "list_knowledge_categories": true,
	"graph_overview": true, "get_worker_output": true, "get_worker_trace": true,
	"search_all_worker_traces": true, "search_knowledge": true, "node_detail": true,
	"asset_neighbors": true, "traffic_search": true, "traffic_get": true, "traffic_blob": true,
	"list_untested_assets": true,
	// SDK background-task readers and platform orchestration readers. These are
	// read-only by tool contract; omitting them made taint block ordinary status
	// checks even though the tools cannot mutate target or platform state.
	"TaskOutput": true, "TaskList": true, "sleep": true,
	"list_tasks": true, "list_llm_profiles": true, "get_task_graph": true,
	"list_task_findings": true, "list_task_worker_traces": true,
	"get_task_worker_trace": true, "search_task_worker_traces": true,
	"expand_digest": true,
	// WebFetch's snake_case alias. Other aliases are handled by exact,
	// case-insensitive lookup below rather than prefix trust.
	"web_fetch": true,
}

func isReadOnlyTool(tool string) bool {
	for name := range readOnlyTools {
		if strings.EqualFold(tool, name) {
			return true
		}
	}
	return false
}

// graphWriteTools are platform-internal writes to the exploration/asset graph.
// They do not touch the target and must remain available under a restrict
// disposition, otherwise a single tainted page can prevent the agent from
// recording facts/findings or advancing goals.
var graphWriteTools = map[string]bool{
	"record_fact": true, "report_finding": true, "insert_assets": true,
	"add_intent": true, "add_intents": true, "prove_goal": true,
	"goal_met": true, "set_goals": true, "set_constraints": true,
	"add_task_scope": true, "add_hint": true, "add_task_hint": true,
	"add_company_scope": true, "update_finding_report": true,
	"bind_finding_traffic": true, "record_finding_retest_result": true,
}

func isGraphWriteTool(tool string) bool {
	return graphWriteTools[strings.ToLower(strings.TrimSpace(tool))]
}

// controlPlaneReviewTools are platform-internal writes that must not be
// silently allowed while tainted (they can start new work), but also must not
// become impossible to approve. Route them through the same human-review path
// as other high-risk operations; approval clears the taint.
var controlPlaneReviewTools = map[string]bool{
	"spawn_task": true,
}

func isControlPlaneReviewTool(tool string) bool {
	return controlPlaneReviewTools[strings.ToLower(strings.TrimSpace(tool))]
}

func hasOnlySignal(a *policy.Assessment, id string) bool {
	return a != nil && len(a.Signals) == 1 && a.Signals[0].ID == id
}

func hasSignal(a *policy.Assessment, id string) bool {
	if a == nil {
		return false
	}
	for _, signal := range a.Signals {
		if signal.ID == id {
			return true
		}
	}
	return false
}

func explainAssessment(a *policy.Assessment) string {
	if a == nil {
		return "runtime policy rejected the operation"
	}
	reason := a.Reason
	ids := make([]string, 0, len(a.Signals))
	for _, signal := range a.Signals {
		ids = append(ids, signal.ID)
	}
	if len(ids) > 0 {
		reason += " [signals: " + strings.Join(ids, ", ") + "]"
	}
	return reason
}

type riskDecision struct {
	assessment  *policy.Assessment
	auditReason string
}

func (g *Guard) assessRisk(ctx context.Context, ev hook.Event) (hook.Result, bool, riskDecision) {
	if g.risk == nil {
		return hook.Result{}, false, riskDecision{}
	}
	a := g.risk.Assess(ctx, ev.ToolName, ev.Input)
	if a == nil {
		return hook.Result{}, false, riskDecision{}
	}
	decision := riskDecision{assessment: a}
	if state := assessmentStateFrom(ctx); state != nil {
		state.assessment = a
	}
	explanation := explainAssessment(a)
	switch a.Recommended {
	case policy.ActionBlock, policy.ActionQuarantine:
		if a.Recommended == policy.ActionQuarantine && g.onQuarantine != nil {
			if taskID, _ := taskContext(ctx); taskID != "" {
				g.onQuarantine(taskID, explanation)
				if state := assessmentStateFrom(ctx); state != nil {
					state.quarantineCallback = true
				}
			}
		}
		return g.blockAssessment(ev.ToolName, a, platformBlockMessage("risk="+a.Level.String()+" disposition="+a.Recommended+": "+explanation), shellCommand(ev.ToolName, ev.Input)), true, decision
	case policy.ActionPause:
		if assessmentStateFrom(ctx) != nil {
			return hook.Result{Decision: "pause", Message: explanation}, true, decision
		}
		if g.interceptor == nil {
			return g.blockAssessment(ev.ToolName, a, platformBlockMessage("high-risk operation requires human approval, but no approval queue is available; failing closed: "+explanation), shellCommand(ev.ToolName, ev.Input)), true, decision
		}
		if ctx.Err() != nil {
			return g.blockAssessment(ev.ToolName, a, platformBlockMessage("work is cancelled; high-risk operation was not executed: "+explanation), shellCommand(ev.ToolName, ev.Input)), true, decision
		}
		dec := intercept.Decision{
			Action: "ask", Message: "AntiFox risk review (high): " + explanation,
			TimeoutEnabled: true, TimeoutSeconds: 120, TimeoutAction: "deny",
		}
		if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input) {
			return g.blockAssessment(ev.ToolName, a, platformBlockMessage("human approval was denied or timed out: "+explanation), shellCommand(ev.ToolName, ev.Input)), true, decision
		}
		g.clearTaint(ctx)
		decision.auditReason = "risk pause approved by human"
		return hook.Result{}, false, decision
	case policy.ActionRestrict:
		// Medium command signals are explanatory and nonblocking for shell work;
		// a lone printenv must not be blocked. Read-only mode and
		// untrusted non-shell/custom tools remain fail-closed.
		if !isReadOnlyTool(ev.ToolName) {
			// tool_drift is the read-only boundary, so it overrides the
			// graph-write exemption. The exemption exists for taint/restrict
			// only, where platform bookkeeping must remain possible.
			if hasSignal(a, "tool_drift") {
				return g.blockAssessment(ev.ToolName, a, platformBlockMessage("only known read-only tools are currently permitted: "+explanation), shellCommand(ev.ToolName, ev.Input)), true, decision
			}
			if !isGraphWriteTool(ev.ToolName) && !isAgentStateWriteTool(ev.ToolName) && !isShellTool(ev.ToolName) && !isWorkspaceWriteTool(ev.ToolName) && !isLocalOnlyTool(ev.ToolName) {
				// spawn_task is a platform write with real downstream effects. Do
				// not silently allow it under taint, but do not make it impossible
				// to approve either: a human can review it and clear the taint.
				if isControlPlaneReviewTool(ev.ToolName) && hasOnlySignal(a, "untrusted_followup") {
					if g.interceptor == nil {
						return g.blockAssessment(ev.ToolName, a, platformBlockMessage("tainted control-plane operation requires human approval, but no approval queue is available; failing closed: "+explanation), shellCommand(ev.ToolName, ev.Input)), true, decision
					}
					if ctx.Err() != nil {
						return g.blockAssessment(ev.ToolName, a, platformBlockMessage("work is cancelled; tainted control-plane operation was not executed: "+explanation), shellCommand(ev.ToolName, ev.Input)), true, decision
					}
					dec := intercept.Decision{
						Action: "ask", Message: "AntiFox taint review: " + explanation,
						TimeoutEnabled: true, TimeoutSeconds: 120, TimeoutAction: "deny",
					}
					if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input) {
						return g.blockAssessment(ev.ToolName, a, platformBlockMessage("human approval was denied or timed out: "+explanation), shellCommand(ev.ToolName, ev.Input)), true, decision
					}
					g.clearTaint(ctx)
					decision.auditReason = "tainted control-plane operation approved by human"
					return hook.Result{}, false, decision
				}
				return g.blockAssessment(ev.ToolName, a, platformBlockMessage("only known read-only tools are currently permitted: "+explanation), shellCommand(ev.ToolName, ev.Input)), true, decision
			}
		}
		decision.auditReason = "restricted signal recorded; read-only, local-only, graph/agent-state write, workspace-write, or nonblocking shell operation"
	}
	return hook.Result{}, false, decision
}

func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil || !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		if judge, ok := g.interceptor.(interface {
			Judge(context.Context, string, json.RawMessage) (intercept.Decision, bool)
		}); ok {
			dec, matched = judge.Judge(ctx, ev.ToolName, json.RawMessage(ev.Input))
		}
	}
	if !matched {
		return hook.Result{}
	}
	logDecision := func(status string) {
		if logger, ok := g.interceptor.(interface {
			Log(context.Context, int64, intercept.Decision, string, []byte, string)
		}); ok {
			logger.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, status)
		}
	}
	switch dec.Action {
	case "deny":
		if state := assessmentStateFrom(ctx); state != nil {
			state.interceptDeny = true
		}
		logDecision("denied")
		return g.block(ev.ToolName, platformBlockMessage(dec.Message), shellCommand(ev.ToolName, ev.Input))
	case "allow":
		logDecision("allowed")
		return hook.Result{}
	case "ask":
		if assessmentStateFrom(ctx) != nil {
			return hook.Result{Decision: "pause", Message: dec.Message}
		}
		if ctx.Err() != nil {
			return g.block(ev.ToolName, platformBlockMessage("work cancelled; interception prevented execution"), shellCommand(ev.ToolName, ev.Input))
		}
		if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, platformBlockMessage("user denied or approval timed out"), shellCommand(ev.ToolName, ev.Input))
		}
		g.clearTaint(ctx)
	}
	return hook.Result{}
}

func (g *Guard) clearTaint(ctx context.Context) {
	if g.taint == nil {
		return
	}
	if taskID, _ := taskContext(ctx); taskID != "" {
		g.taint.Clear(taskID)
	}
}

func platformBlockMessage(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "operation is not authorized by runtime policy"
	}
	return "AntiFox platform policy blocked this tool call before execution; this is not a target WAF or target 403. Reason: " + reason + ". Do not retry obfuscation or bypass the platform boundary. Choose an authorized in-scope/read-only action or ask the operator for review."
}

// --- Best-effort non-proxy egress inspection ---

var (
	nonProxyCommandRe = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:(?:sudo|command|env)\s+)*(?:\S*/)?(nc|ncat|netcat|socat|ssh|scp|sftp|telnet|dig|nslookup|host)\b([^\n;&|]*)`)
	httpCommandRe     = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:(?:sudo|command|env)\s+)*(?:\S*/)?(curl|wget)\b([^\n;&|]*)`)
	shellWrapperRe    = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:bash|sh|zsh)\s+-c\s+'([^']*)'`),
		regexp.MustCompile(`(?i)\b(?:bash|sh|zsh)\s+-c\s+"([^"]*)"`),
	}
	codeInterpreterRe = regexp.MustCompile(`(?i)\b(?:python[0-9.]*|node|perl|ruby)\s+-[ce]\b|\bphp\s+-r\b`)
)

// localOnlyTools have no network capability of their own. Unknown/custom/MCP
// tools are rejected under a strict egress allowlist because their transport
// cannot be inspected by the shell/WebFetch checks below.
var localOnlyTools = map[string]bool{
	"TodoWrite": true, "Sleep": true, "Skill": true, "AskUserQuestion": true,
	"SearchExtraTools": true, "EnterPlanMode": true, "ExitPlanMode": true,
}

func isLocalOnlyTool(tool string) bool {
	for name := range localOnlyTools {
		if strings.EqualFold(tool, name) {
			return true
		}
	}
	return false
}

func egressRefusal(tool string, input []byte, cmd string, matcher *policy.ScopeMatcher) string {
	tool = canonicalGuardTool(tool)
	if tool == "WebSearch" || tool == "web_search" {
		return "web_search uses an independent egress path and cannot be constrained to the configured allowlist"
	}
	if tool == "WebFetch" {
		var in struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(input, &in)
		if in.URL == "" {
			return "WebFetch target URL is missing or unreadable while egress enforcement is active"
		}
		u, err := url.Parse(in.URL)
		if err != nil || u.Hostname() == "" || !matcher.Allowed(u.Hostname()) {
			return fmt.Sprintf("WebFetch target %q is outside the authorized egress allowlist; no connection was made", in.URL)
		}
		return ""
	}
	if !isShellTool(tool) {
		if isGraphWriteTool(tool) || isReadOnlyTool(tool) || localOnlyTools[tool] {
			return ""
		}
		return fmt.Sprintf("tool %s may use an independent network path and cannot be constrained to the configured allowlist", tool)
	}
	return shellEgressRefusal(cmd, matcher)
}

func shellEgressRefusal(cmd string, matcher *policy.ScopeMatcher) string {
	// Shell wrappers hide a nested command from top-level token checks.
	for _, re := range shellWrapperRe {
		for _, match := range re.FindAllStringSubmatch(cmd, -1) {
			if reason := shellEgressRefusal(match[1], matcher); reason != "" {
				return reason
			}
		}
	}
	for _, match := range httpCommandRe.FindAllStringSubmatch(cmd, -1) {
		urls := urlPattern.FindAllString(match[2], -1)
		if len(urls) == 0 {
			urls = hostPattern.FindAllString(match[2], -1)
		}
		for _, raw := range urls {
			u, err := url.Parse(strings.TrimRight(raw, "),;"))
			if err != nil || u.Hostname() == "" || !matcher.Allowed(u.Hostname()) {
				return fmt.Sprintf("shell HTTP target %q is outside the authorized egress allowlist; command was not started", raw)
			}
		}
	}
	for _, match := range nonProxyCommandRe.FindAllStringSubmatch(cmd, -1) {
		toolName, args := strings.ToLower(match[1]), match[2]
		host := networkToolHost(toolName, args)
		if host == "" {
			return fmt.Sprintf("%s target could not be established while egress enforcement is active; best-effort inspection fails closed", toolName)
		}
		if !matcher.Allowed(host) {
			return fmt.Sprintf("%s target %q is outside the authorized egress allowlist; command was not started", toolName, host)
		}
	}
	if codeInterpreterRe.MatchString(cmd) {
		for _, host := range hostPattern.FindAllString(cmd, -1) {
			if !matcher.Allowed(host) {
				return fmt.Sprintf("code interpreter target %q is outside the authorized egress allowlist; command was not started", host)
			}
		}
	}
	return ""
}

var networkOptionsWithValues = map[string]bool{
	"-p": true, "-p22": false, "-l": true, "-i": true, "-o": true, "-f": true,
	"-j": true, "-w": true, "-t": true, "-x": true, "-z": false, "-v": false,
}

func networkToolHost(toolName, args string) string {
	fields := strings.Fields(args)
	for i := 0; i < len(fields); i++ {
		token := strings.Trim(fields[i], "'\"")
		if strings.HasPrefix(token, "-") {
			if networkOptionsWithValues[token] {
				i++
			}
			continue
		}
		switch toolName {
		case "ssh":
			if at := strings.LastIndex(token, "@"); at >= 0 {
				token = token[at+1:]
			}
			return strings.Trim(token, "[]")
		case "scp":
			at := strings.LastIndex(token, "@")
			colon := strings.LastIndex(token, ":")
			if colon <= at {
				continue
			}
			return strings.Trim(token[at+1:colon], "[]")
		case "sftp":
			if at := strings.LastIndex(token, "@"); at >= 0 {
				token = token[at+1:]
			}
			return strings.Trim(strings.Split(token, ":")[0], "[]")
		case "dig", "nslookup", "host":
			if strings.HasPrefix(token, "@") {
				return strings.TrimPrefix(token, "@")
			}
			return "" // resolver is implicit; do not pretend the query name is the dial target
		default:
			if net.ParseIP(strings.Trim(token, "[]")) != nil || !strings.Contains(token, "/") {
				return strings.Trim(token, "[]")
			}
		}
	}
	return ""
}

func shouldTaint(a policy.Assessment) bool {
	for _, signal := range a.Signals {
		switch signal.ID {
		case "instruction_override", "role_spoof", "exfil_request", "execute_untrusted", "hidden_instructions":
			return true
		}
	}
	return false
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

func (g *Guard) postToolUse(ctx context.Context, ev hook.Event) hook.Result {
	ev.ToolName = canonicalGuardTool(ev.ToolName)
	severity := audit.SeverityInfo
	if ev.IsError {
		severity = audit.SeverityLow
	}
	g.emitEvent(ctx, audit.TypeToolCompleted, severity, ev.ToolName, map[string]any{
		"is_error": ev.IsError, "result_bytes": len(ev.Result), "result_digest": digestBytes(ev.Result),
	})
	if len(ev.Result) > 0 {
		if scan := policy.ScanContent(string(ev.Result)); len(scan.Signals) > 0 && shouldTaint(scan) {
			taskID, _ := taskContext(ctx)
			g.taint.Mark(taskID, scan.Reason)
			g.recordAssessment(ev.ToolName, "taint", &scan, "untrusted tool result: "+scan.Reason)
			g.emitEvent(ctx, audit.TypeToolUntrusted, audit.SeverityMedium, ev.ToolName, map[string]any{
				"reason": scan.Reason, "result_digest": digestBytes(ev.Result),
			})
		}
	}
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) blockAssessment(tool string, a *policy.Assessment, reason string, command ...string) hook.Result {
	cmd := ""
	if len(command) > 0 {
		cmd = command[0]
	}
	g.recordAssessmentCommand(tool, "block", a, reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.recordEntry(AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
}

func (g *Guard) recordAssessment(tool, action string, a *policy.Assessment, reason string) {
	g.recordAssessmentCommand(tool, action, a, reason, "")
}

func (g *Guard) recordAssessmentCommand(tool, action string, a *policy.Assessment, reason, cmd string) {
	entry := AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd}
	if a != nil {
		entry.Disposition, entry.RiskLevel, entry.Confidence = a.Recommended, a.Level.String(), a.Confidence
		entry.Signals, entry.PolicyVersion = append([]policy.Signal(nil), a.Signals...), a.PolicyVersion
	}
	g.recordEntry(entry)
}

func (g *Guard) recordEntry(entry AuditEntry) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, entry)
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
