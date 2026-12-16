package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"antifox/intercept"
	"antifox/security/policy"
)

type judgeStubInterceptor struct {
	stubInterceptor
	judgeDecision intercept.Decision
	judgeCalls    int
	logs          []string
}

func (s *judgeStubInterceptor) Judge(context.Context, string, json.RawMessage) (intercept.Decision, bool) {
	s.judgeCalls++
	return s.judgeDecision, true
}

func (s *judgeStubInterceptor) Log(_ context.Context, _ int64, _ intercept.Decision, _ string, _ []byte, status string) {
	s.logs = append(s.logs, status)
}

func TestJudgeCannotOverrideEarlierRiskDenial(t *testing.T) {
	ic := &judgeStubInterceptor{judgeDecision: intercept.Decision{Action: "allow"}}
	g := newGuard(ic).WithRisk(riskFunc(func(context.Context, string, []byte) *policy.Assessment {
		return &policy.Assessment{Level: policy.LevelCritical, LevelName: "critical", Recommended: policy.ActionBlock, Reason: "earlier risk denial", PolicyVersion: policy.DefaultPolicyVersion}
	}))
	blocked, message := callGuard(t, g, context.Background(), "Bash", "id")
	if !blocked || !strings.Contains(message, "earlier risk denial") {
		t.Fatalf("risk denial was not terminal: blocked=%v message=%q", blocked, message)
	}
	if ic.matches != 0 || ic.judgeCalls != 0 {
		t.Fatalf("fallback ran after risk denial: matches=%d judge=%d", ic.matches, ic.judgeCalls)
	}
}

func TestJudgeRunsOnlyAfterNoRuleMatchAndLogsOutcome(t *testing.T) {
	ic := &judgeStubInterceptor{judgeDecision: intercept.Decision{Action: "deny", Message: "judge denial"}}
	g := newGuard(ic)
	blocked, message := callGuard(t, g, context.Background(), "Bash", "id")
	if !blocked || !strings.Contains(message, "judge denial") {
		t.Fatalf("judge denial was not enforced: blocked=%v message=%q", blocked, message)
	}
	if ic.matches != 1 || ic.judgeCalls != 1 || len(ic.logs) != 1 || ic.logs[0] != "denied" {
		t.Fatalf("judge pipeline matches=%d calls=%d logs=%v", ic.matches, ic.judgeCalls, ic.logs)
	}
}

func TestRuleMatchSkipsJudge(t *testing.T) {
	ic := &judgeStubInterceptor{
		stubInterceptor: stubInterceptor{matched: true, decision: intercept.Decision{Action: "allow"}},
		judgeDecision:   intercept.Decision{Action: "deny"},
	}
	g := newGuard(ic)
	if blocked, message := callGuard(t, g, context.Background(), "Bash", "id"); blocked {
		t.Fatalf("matched allow rule was overridden: %q", message)
	}
	if ic.judgeCalls != 0 || len(ic.logs) != 1 || ic.logs[0] != "allowed" {
		t.Fatalf("judge ran after a rule match: calls=%d logs=%v", ic.judgeCalls, ic.logs)
	}
}
