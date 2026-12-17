package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"antifox/db"
	"antifox/intercept"
)

func enableJudgeForTest(t *testing.T, s *Server) intercept.JudgeConfig {
	t.Helper()
	original := s.m.interceptor.GetJudgeConfig()
	t.Cleanup(func() { _ = s.m.interceptor.SetJudgeConfig(original) })
	enabled := original
	enabled.Enabled = true
	enabled.ProfileID = 1
	enabled.TimeoutSeconds = 15
	enabled.FailAction = "ask"
	enabled.AskTimeoutSeconds = 300
	enabled.AskTimeoutAction = "deny"
	if err := s.m.interceptor.SetJudgeConfig(enabled); err != nil {
		t.Fatal(err)
	}
	return enabled
}

// putJudgeAs sends the config through the PUT handler as an authenticated user.
func putJudgeAs(t *testing.T, s *Server, username string, cfg intercept.JudgeConfig) {
	t.Helper()
	rec := securityRequest(t, func(w http.ResponseWriter, r *http.Request) {
		acc := &db.RBACAccess{User: db.RBACUser{Username: username}}
		s.interceptSetJudgeConfig(w, r.WithContext(context.WithValue(r.Context(), accessCtxKey, acc)))
	}, http.MethodPut, "/api/intercept/judge", cfg)
	if rec.Code != http.StatusOK {
		t.Fatalf("judge update status=%d body=%s", rec.Code, rec.Body)
	}
}

// judgeChangeEvent returns the attributes of the judge-change security event
// recorded for actor. Actors are unique per test because the chain is append-only.
func judgeChangeEvent(t *testing.T, s *Server, actor string) map[string]any {
	t.Helper()
	events, err := s.m.pg.ListSecurityEvents(context.Background(), db.SecurityEventFilter{EventType: "policy.decision", Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		var attrs map[string]any
		if err := json.Unmarshal(ev.Attributes, &attrs); err != nil {
			t.Fatal(err)
		}
		if attrs["actor"] == actor && attrs["action"] == "intercept.judge.update" {
			return attrs
		}
	}
	t.Fatalf("no judge change event recorded for %s", actor)
	return nil
}

func TestJudgeCanBeDisabledThroughAPIAndIsAudited(t *testing.T) {
	s := securityLabTestServer(t)
	enableJudgeForTest(t, s)

	get := securityRequest(t, s.interceptGetJudgeConfig, http.MethodGet, "/api/intercept/judge", nil)
	var cfg intercept.JudgeConfig
	if err := json.Unmarshal(get.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Enabled = false
	actor := fmt.Sprintf("judge-disable-%d", time.Now().UnixNano())
	putJudgeAs(t, s, actor, cfg)

	if s.m.interceptor.GetJudgeConfig().Enabled {
		t.Fatal("judge disable was not saved")
	}
	attrs := judgeChangeEvent(t, s, actor)
	changes, _ := attrs["changes"].(map[string]any)
	enabled, _ := changes["enabled"].(map[string]any)
	if len(changes) != 1 || enabled["from"] != true || enabled["to"] != false {
		t.Fatalf("judge disable event changes=%v", attrs["changes"])
	}
}

func TestJudgeSettingChangeIsAudited(t *testing.T) {
	s := securityLabTestServer(t)
	cfg := enableJudgeForTest(t, s)
	cfg.FailAction = "deny"
	cfg.Prompt = "Review the call and answer with the strict verdict JSON."
	actor := fmt.Sprintf("judge-settings-%d", time.Now().UnixNano())
	putJudgeAs(t, s, actor, cfg)

	if got := s.m.interceptor.GetJudgeConfig(); !got.Enabled || got.FailAction != "deny" {
		t.Fatalf("saved judge config=%+v", got)
	}
	changes, _ := judgeChangeEvent(t, s, actor)["changes"].(map[string]any)
	failAction, _ := changes["fail_action"].(map[string]any)
	prompt, _ := changes["prompt"].(map[string]any)
	if len(changes) != 2 || failAction["from"] != "ask" || failAction["to"] != "deny" || prompt["changed"] != true {
		t.Fatalf("judge settings event changes=%v", changes)
	}
	if _, leaked := prompt["to"]; leaked {
		t.Fatal("judge prompt text was copied into the security event")
	}
}

func TestJudgeRoutesUseInterceptRBAC(t *testing.T) {
	for method, want := range map[string]string{http.MethodGet: "intercept:read", http.MethodPut: "intercept:write"} {
		if got := permissionForRequest(method, "/api/intercept/judge"); got != want {
			t.Errorf("%s /api/intercept/judge permission=%q want %q", method, got, want)
		}
	}
}
