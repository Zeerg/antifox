package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"antifox/db"
	"antifox/engine/llm"
	"antifox/guard"
	"antifox/intercept"
	"antifox/llmrec"
	"antifox/security/audit"
)

// chatGuard returns a guard wired with the manager's interceptor, used for chat
// conversations. Called once per applyLLM so a new LLM config always gets a fresh guard.
func (s *Server) chatGuard() *guard.Guard {
	return s.m.newGuard(s.m.interceptor)
}

const judgeWorkerLane = "judge"

// wireInterceptReviewer resolves the configured profile for every review and
// records usage in a dedicated judge lane. It never runs inside the finding or
// approval write paths.
func (s *Server) wireInterceptReviewer() {
	s.m.interceptor.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		if profileID == 0 {
			if profile, err := s.m.pg.ActiveProfile(); err == nil && profile != nil {
				profileID = profile.ID
			}
		}
		if profileID == 0 {
			return intercept.Decision{}, errors.New("no usable judge model is configured")
		}
		provider, _, ok := s.providerForProfile(profileID)
		if !ok {
			return intercept.Decision{ProfileID: profileID}, fmt.Errorf("judge model profile %d is unavailable", profileID)
		}
		ctx = llmrec.WithWorker(ctx, judgeWorkerLane)
		if taskID, _ := intercept.TaskInfo(ctx); taskID != "" {
			ctx = llmrec.WithTaskID(ctx, taskID)
		}
		raw, err := json.Marshal(input)
		if err != nil {
			return intercept.Decision{ProfileID: profileID}, fmt.Errorf("encode judge input: %w", err)
		}
		temperature := 0.0
		message, _, _, err := provider.Complete(ctx, llm.CompletionRequest{
			System:      []string{prompt},
			Messages:    []llm.Message{llm.UserText(string(raw))},
			MaxTokens:   1024,
			Temperature: &temperature,
			Thinking:    "disabled",
		})
		if err != nil {
			return intercept.Decision{ProfileID: profileID}, err
		}
		verdict := intercept.ParseVerdict(message.Text())
		if verdict.Action == "" {
			return intercept.Decision{ProfileID: profileID}, errors.New("judge response did not satisfy the strict verdict contract")
		}
		return intercept.Decision{Action: verdict.Action, Message: verdict.Reason, ProfileID: profileID}, nil
	})
}

// --- intercept rule CRUD ---

func (s *Server) interceptListRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rules, err := pg.ListInterceptRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rules == nil {
		rules = []db.InterceptRule{}
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *Server) interceptCreateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req interceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.policyChangeMu.Lock()
	defer s.policyChangeMu.Unlock()
	gate, err := s.gateInterceptMutation(r.Context(), "intercept-create", func(snapshot *securityPolicySnapshot) {
		var maxID int64
		for _, rule := range snapshot.Rules {
			if rule.ID > maxID {
				maxID = rule.ID
			}
		}
		// New rows receive a larger id than every existing rule. Matching
		// NewSnapshot's (priority DESC, id ASC) order keeps the dry run identical
		// to live evaluation for equal-priority rules.
		snapshot.Rules = append(snapshot.Rules, req.rule(maxID+1))
	})
	if err != nil {
		writeErr(w, 500, "intercept rule was not saved because its regression gate could not run: "+err.Error())
		return
	}
	if gate.Status != "pass" {
		writeGateRejection(w, gate)
		return
	}
	rule, err := pg.CreateInterceptRule(req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction, req.ExpiresAt)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, rule)
}

func (s *Server) interceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req interceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.policyChangeMu.Lock()
	defer s.policyChangeMu.Unlock()
	gate, err := s.gateInterceptMutation(r.Context(), "intercept-update", func(snapshot *securityPolicySnapshot) {
		for i := range snapshot.Rules {
			if snapshot.Rules[i].ID == id {
				snapshot.Rules[i] = req.rule(id)
				return
			}
		}
	})
	if err != nil {
		writeErr(w, 500, "intercept rule was not saved because its regression gate could not run: "+err.Error())
		return
	}
	if gate.Status != "pass" {
		writeGateRejection(w, gate)
		return
	}
	rule, err := pg.UpdateInterceptRule(id, req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction, req.ExpiresAt)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, rule)
}

func (s *Server) interceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	s.policyChangeMu.Lock()
	defer s.policyChangeMu.Unlock()
	gate, err := s.gateInterceptMutation(r.Context(), "intercept-delete", func(snapshot *securityPolicySnapshot) {
		rules := snapshot.Rules[:0]
		for _, rule := range snapshot.Rules {
			if rule.ID != id {
				rules = append(rules, rule)
			}
		}
		snapshot.Rules = rules
	})
	if err != nil {
		writeErr(w, 500, "intercept rule was not deleted because its regression gate could not run: "+err.Error())
		return
	}
	if gate.Status != "pass" {
		writeGateRejection(w, gate)
		return
	}
	if err := pg.DeleteInterceptRule(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) interceptToggleRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.policyChangeMu.Lock()
	defer s.policyChangeMu.Unlock()
	gate, err := s.gateInterceptMutation(r.Context(), "intercept-toggle", func(snapshot *securityPolicySnapshot) {
		for i := range snapshot.Rules {
			if snapshot.Rules[i].ID == id {
				snapshot.Rules[i].Enabled = req.Enabled
			}
		}
	})
	if err != nil {
		writeErr(w, 500, "intercept rule was not changed because its regression gate could not run: "+err.Error())
		return
	}
	if gate.Status != "pass" {
		writeGateRejection(w, gate)
		return
	}
	if err := pg.ToggleInterceptRule(id, req.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}

// --- pending (ask) ---

func (s *Server) interceptListPending(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	pending, err := pg.ListPendingIntercepts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if pending == nil {
		pending = []db.InterceptPending{}
	}
	writeJSON(w, 200, map[string]any{"pending": pending})
}

func (s *Server) interceptGetOne(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	p, err := pg.GetInterceptDetail(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) interceptListTaskItems(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := r.PathValue("taskID")
	if taskID == "" {
		writeErr(w, 400, "bad task id")
		return
	}
	items, err := pg.ListTaskIntercepts(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) interceptHistory(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListAllIntercepts(200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) interceptDecide(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	var req struct {
		Decision string `json:"decision"` // "allowed" | "denied"
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Decision != "allowed" && req.Decision != "denied" {
		writeErr(w, 400, "decision must be allowed or denied")
		return
	}
	if err := s.m.interceptor.Decide(id, req.Decision == "allowed"); err != nil {
		if errors.Is(err, intercept.ErrAlreadyDecided) {
			writeErr(w, 409, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	if rec := s.auditFor(); rec != nil {
		severity := audit.SeverityLow
		if req.Decision == "denied" {
			severity = audit.SeverityMedium
		}
		rec.Emit(r.Context(), &audit.Event{
			Agent: "console", Type: audit.TypePolicyVerdict, Severity: severity,
			Attributes: map[string]any{
				"source": "intercept_approval", "pending_id": id, "decision": req.Decision,
				"actor": auditActor(r),
			},
		})
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) interceptExecution(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	execution, err := s.m.pg.GetInterceptExecution(id)
	if err != nil {
		if errors.Is(err, db.ErrInterceptExecutionUnavailable) || errors.Is(err, db.ErrInterceptSessionDeleted) {
			writeErr(w, 404, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, execution)
}

// --- tool-config (global tool interception scope) ---

// interceptGetToolConfig returns the list of tool names that are currently
// configured to enter the intercept rule system.
func (s *Server) interceptGetToolConfig(w http.ResponseWriter, r *http.Request) {
	tools, err := s.m.interceptor.GetEnabledTools()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"enabled_tools": tools})
}

// interceptSetToolConfig replaces the list of tool names that should enter
// the intercept rule system.
func (s *Server) interceptSetToolConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnabledTools []string `json:"enabled_tools"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.EnabledTools == nil {
		req.EnabledTools = []string{}
	}
	s.policyChangeMu.Lock()
	defer s.policyChangeMu.Unlock()
	gate, err := s.gateInterceptMutation(r.Context(), "intercept-tool-config", func(snapshot *securityPolicySnapshot) {
		snapshot.EnabledTools = append([]string(nil), req.EnabledTools...)
	})
	if err != nil {
		writeErr(w, 500, "intercept tool config was not saved because its regression gate could not run: "+err.Error())
		return
	}
	if gate.Status != "pass" {
		writeGateRejection(w, gate)
		return
	}
	if err := s.m.interceptor.SetEnabledTools(req.EnabledTools); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// --- helpers ---

type interceptRuleReq struct {
	Name           string     `json:"name"`
	Enabled        bool       `json:"enabled"`
	Priority       int        `json:"priority"`
	MatchTarget    string     `json:"match_target"`
	MatchType      string     `json:"match_type"`
	Pattern        string     `json:"pattern"`
	Action         string     `json:"action"`
	Message        string     `json:"message"`
	TimeoutEnabled bool       `json:"timeout_enabled"`
	TimeoutSeconds int        `json:"timeout_seconds"`
	TimeoutAction  string     `json:"timeout_action"`
	ExpiresAt      *time.Time `json:"expires_at"`
}

func (req interceptRuleReq) rule(id int64) db.InterceptRule {
	return db.InterceptRule{ID: id, Name: req.Name, Enabled: req.Enabled, Priority: req.Priority,
		MatchTarget: req.MatchTarget, MatchType: req.MatchType, Pattern: req.Pattern, Action: req.Action,
		Message: req.Message, TimeoutEnabled: req.TimeoutEnabled, TimeoutSeconds: req.TimeoutSeconds,
		TimeoutAction: req.TimeoutAction, ExpiresAt: req.ExpiresAt}
}

func validateInterceptRuleReq(req interceptRuleReq) error {
	if req.Name == "" {
		return fmt.Errorf("name must not be empty")
	}
	switch req.MatchTarget {
	case "tool_name", "tool_input":
	default:
		return fmt.Errorf("match_target must be tool_name or tool_input")
	}
	switch req.MatchType {
	case "string", "regex":
	default:
		return fmt.Errorf("match_type must be string or regex")
	}
	if req.Pattern == "" {
		return fmt.Errorf("pattern must not be empty")
	}
	switch req.Action {
	case "allow", "deny", "ask":
	default:
		return fmt.Errorf("action must be allow, deny or ask")
	}
	if req.MatchType == "regex" {
		if _, err := regexp.Compile(req.Pattern); err != nil {
			return fmt.Errorf("pattern is not a valid regex: %w", err)
		}
	}
	if req.Action == "ask" && req.TimeoutEnabled && req.TimeoutAction != "deny" {
		return fmt.Errorf("approval timeout action must be deny; allowing on timeout bypasses human review")
	}
	return nil
}
