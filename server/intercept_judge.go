package server

import (
	"net/http"
	"strings"

	"antifox/intercept"
	"antifox/security/audit"
)

func (s *Server) interceptGetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.m.interceptor.GetJudgeConfig())
}

func (s *Server) interceptSetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	var req intercept.JudgeConfig
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.AskTimeoutAction == "allow" {
		writeErr(w, 400, "judge approval timeout must be deny; allowing on timeout bypasses human review")
		return
	}
	if req.Enabled && req.ProfileID <= 0 {
		writeErr(w, 400, "judge profile is required when the judge is enabled")
		return
	}
	if err := req.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// The judge only reviews calls no rule matched, so the rule regression gate
	// has nothing to evaluate here; the change is accountable through the audit
	// chain instead.
	s.policyChangeMu.Lock()
	defer s.policyChangeMu.Unlock()
	if err := s.recordJudgeChange(r, s.m.interceptor.GetJudgeConfig(), req); err != nil {
		writeErr(w, 500, "judge config was not saved because the change could not be recorded: "+err.Error())
		return
	}
	if err := s.m.interceptor.SetJudgeConfig(req); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// judgeConfigChanges lists the fields that differ between two judge configs as
// field -> {from, to}. The prompt is reported only as changed so policy text
// never lands in the audit chain.
func judgeConfigChanges(before, after intercept.JudgeConfig) map[string]any {
	changes := map[string]any{}
	diff := func(field string, from, to any) {
		if from != to {
			changes[field] = map[string]any{"from": from, "to": to}
		}
	}
	diff("enabled", before.Enabled, after.Enabled)
	diff("profile_id", before.ProfileID, after.ProfileID)
	diff("timeout_seconds", before.TimeoutSeconds, after.TimeoutSeconds)
	diff("fail_action", before.FailAction, after.FailAction)
	diff("ask_timeout_seconds", before.AskTimeoutSeconds, after.AskTimeoutSeconds)
	diff("ask_timeout_action", before.AskTimeoutAction, after.AskTimeoutAction)
	if storedJudgePrompt(before.Prompt) != storedJudgePrompt(after.Prompt) {
		changes["prompt"] = map[string]any{"changed": true}
	}
	return changes
}

// storedJudgePrompt maps a prompt to the policy SetJudgeConfig keeps: blank and
// default-equivalent prompts both mean the built-in policy.
func storedJudgePrompt(prompt string) string {
	if trimmed := strings.TrimSpace(prompt); trimmed == "" || trimmed == strings.TrimSpace(intercept.DefaultJudgePrompt) {
		return intercept.DefaultJudgePrompt
	}
	return prompt
}

// recordJudgeChange writes who changed which judge settings to the security
// event chain synchronously, so a change whose record cannot be persisted is
// refused. A request that changes nothing records nothing.
func (s *Server) recordJudgeChange(r *http.Request, before, after intercept.JudgeConfig) error {
	rec := s.auditFor()
	changes := judgeConfigChanges(before, after)
	if rec == nil || len(changes) == 0 {
		return nil
	}
	severity := audit.SeverityLow
	if before.Enabled && !after.Enabled {
		severity = audit.SeverityMedium
	}
	return rec.EmitSync(r.Context(), &audit.Event{
		Agent: "console", Type: audit.TypePolicyVerdict, Severity: severity,
		Attributes: map[string]any{
			"action": "intercept.judge.update", "actor": auditActor(r), "changes": changes,
		},
	})
}
