// Package intercept implements the user-configurable tool-call interception layer.
// Rules are loaded from the database, cached in memory, and evaluated in priority
// order (highest first) on every PreToolUse event. Three actions are supported:
//
//   - allow: immediately permits the call, skipping lower-priority rules.
//   - deny:  blocks the call and returns a message to the model.
//   - ask:   blocks the call, creates an intercept_pending record, writes an
//     activity to the active conversation, then waits for the user to approve or
//     deny via the /api/intercept/pending/{id}/decide endpoint.
//
// The timeout behaviour is configurable at runtime via SetTimeoutConfig.
package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"antifox/db"
	"antifox/engine/toolidentity"
)

// ctxKey is the unexported context key type to avoid collisions.
type ctxKey int

// ConvIDKey stores the active conversation ID in a context.Context so the
// interceptor can associate "ask" pending records with the right conversation.
const ConvIDKey ctxKey = 0

// WithConvID returns a child context carrying convID.
func WithConvID(ctx context.Context, convID int64) context.Context {
	return context.WithValue(ctx, ConvIDKey, convID)
}

// ConvIDFromContext extracts the conversation ID (0 if absent).
func ConvIDFromContext(ctx context.Context) int64 {
	v, _ := ctx.Value(ConvIDKey).(int64)
	return v
}

// taskCtxKey is a separate unexported key type for task context values.
type taskCtxKey int

const (
	taskInfoCtxKey taskCtxKey = 1
	taskEmitCtxKey taskCtxKey = 2
)

type taskCtxInfo struct{ taskID, agentName string }

// WithTaskContext injects task metadata and an emit function into ctx so that
// HandleAsk can tag pending records and write intercept_request activities to
// the task's exploration stream (making them appear inline in session transcripts).
func WithTaskContext(ctx context.Context, taskID, agentName string, emit func(db.Activity)) context.Context {
	ctx = context.WithValue(ctx, taskInfoCtxKey, taskCtxInfo{taskID, agentName})
	if emit != nil {
		ctx = context.WithValue(ctx, taskEmitCtxKey, emit)
	}
	return ctx
}

func taskInfoFromCtx(ctx context.Context) (taskID, agentName string) {
	if v, ok := ctx.Value(taskInfoCtxKey).(taskCtxInfo); ok {
		return v.taskID, v.agentName
	}
	return "", ""
}

// TaskInfo exposes task metadata to the guard's risk and audit layers.
func TaskInfo(ctx context.Context) (taskID, agentName string) {
	return taskInfoFromCtx(ctx)
}

func taskEmitFromCtx(ctx context.Context) func(db.Activity) {
	f, _ := ctx.Value(taskEmitCtxKey).(func(db.Activity))
	return f
}

// compiledRule is an InterceptRule with the regex pre-compiled (nil for string rules).
type compiledRule struct {
	db.InterceptRule
	re *regexp.Regexp
}

// pendingManager tracks in-flight "ask" requests via per-request channels.
type pendingManager struct {
	mu sync.Mutex
	ch map[int64]chan bool
}

func newPendingManager() *pendingManager { return &pendingManager{ch: map[int64]chan bool{}} }

func (p *pendingManager) add(id int64) chan bool {
	ch := make(chan bool, 1)
	p.mu.Lock()
	p.ch[id] = ch
	p.mu.Unlock()
	return ch
}

func (p *pendingManager) resolve(id int64, allowed bool) {
	p.mu.Lock()
	ch, ok := p.ch[id]
	delete(p.ch, id)
	p.mu.Unlock()
	if ok {
		ch <- allowed
	}
}

func (p *pendingManager) remove(id int64) {
	p.mu.Lock()
	delete(p.ch, id)
	p.mu.Unlock()
}

// Reviewer runs the LLM fallback judge for one tool call. The server injects
// this callback so this package does not depend on a provider implementation.
type Reviewer func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error)

// Interceptor loads intercept rules from the database and evaluates them on
// tool calls. It is safe for concurrent use.
type Interceptor struct {
	db           *db.DB
	mu           sync.RWMutex
	cached       []compiledRule  // sorted by priority DESC; nil means not loaded yet
	enabledTools map[string]bool // nil means not loaded yet
	pending      *pendingManager
	reviewer     Reviewer
}

// SetReviewer installs or removes the fallback judge callback.
func (i *Interceptor) SetReviewer(r Reviewer) {
	i.mu.Lock()
	i.reviewer = r
	i.mu.Unlock()
}

// defaultEnabledTools is the hard-coded set of tools that enter the intercept
// rule system when no intercept_enabled_tools setting has been saved.
var defaultEnabledTools = []string{
	"Bash", "WebFetch", "web_search",
	"shell_open", "shell_send",
	"Write", "Edit", "MultiEdit",
}

// New creates an Interceptor backed by d. The rule cache is lazy-loaded on
// first use.
func New(d *db.DB) *Interceptor {
	return &Interceptor{db: d, pending: newPendingManager()}
}

// NewSnapshot builds the same rule matcher over an immutable candidate policy.
// It is intended for Guard.Assess dry runs; approval prompts never enter the
// pending manager on that path. Invalid regexes retain the live matcher's skip
// behavior, and rule ordering is identical to ListInterceptRules.
func NewSnapshot(rules []db.InterceptRule, enabledTools []string) *Interceptor {
	i := &Interceptor{pending: newPendingManager(), cached: []compiledRule{}, enabledTools: map[string]bool{}}
	ordered := append([]db.InterceptRule(nil), rules...)
	sort.SliceStable(ordered, func(a, b int) bool {
		if ordered[a].Priority == ordered[b].Priority {
			return ordered[a].ID < ordered[b].ID
		}
		return ordered[a].Priority > ordered[b].Priority
	})
	for _, rule := range ordered {
		if !rule.Enabled || rule.ExpiresAt != nil && !rule.ExpiresAt.After(time.Now()) {
			continue
		}
		compiled := compiledRule{InterceptRule: rule}
		if rule.MatchType == "regex" {
			re, err := regexp.Compile(rule.Pattern)
			if err != nil {
				continue
			}
			compiled.re = re
		}
		i.cached = append(i.cached, compiled)
	}
	for _, name := range enabledTools {
		i.enabledTools[name] = true
	}
	return i
}

// Invalidate clears the in-memory rule cache and the enabled-tools cache.
// The next call to Match or IsToolEnabled will reload from the database.
// Call this after any CRUD operation on rules or tool config.
func (i *Interceptor) Invalidate() {
	i.mu.Lock()
	i.cached = nil
	i.enabledTools = nil
	i.mu.Unlock()
}

func (i *Interceptor) loadLocked() error {
	rules, err := i.db.ListInterceptRules()
	if err != nil {
		return err
	}
	var out []compiledRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				// A broken rule must not silently remove a protection. Surface
				// the error so Match/IsToolEnabled fail toward human review.
				i.cached = nil
				return fmt.Errorf("invalid intercept regex %q: %w", r.Pattern, err)
			}
			cr.re = re
		}
		out = append(out, cr)
	}
	i.cached = out

	// Load enabled-tools set from settings, falling back to hard-coded defaults.
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		i.enabledTools = nil
		return fmt.Errorf("read intercept tool scope: %w", err)
	}
	if !ok {
		m := make(map[string]bool, len(defaultEnabledTools))
		for _, n := range defaultEnabledTools {
			m[n] = true
		}
		i.enabledTools = m
	} else {
		var names []string
		if err := json.Unmarshal([]byte(val), &names); err != nil {
			i.enabledTools = nil
			return fmt.Errorf("decode intercept tool scope: %w", err)
		}
		m := make(map[string]bool, len(names))
		for _, n := range names {
			m[n] = true
		}
		i.enabledTools = m
	}
	return nil
}

func (i *Interceptor) rules() ([]compiledRule, error) {
	i.mu.RLock()
	if i.cached != nil {
		out := i.cached
		i.mu.RUnlock()
		return out, nil
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cached != nil {
		return i.cached, nil
	}
	if err := i.loadLocked(); err != nil {
		return nil, err
	}
	return i.cached, nil
}

// IsToolEnabled returns true if the named tool is in the intercept-enabled set
// (i.e. it should enter the rule-matching path). Uses the same double-check lock
// pattern as rules().
func (i *Interceptor) IsToolEnabled(name string) bool {
	name = toolidentity.Canonical(name)
	i.mu.RLock()
	if i.enabledTools != nil {
		v := i.enabledTools[name]
		i.mu.RUnlock()
		return v
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.enabledTools == nil {
		if err := i.loadLocked(); err != nil {
			// Let Match surface the rule-read failure as an ask instead of
			// bypassing interception while the enabled-tools cache is cold.
			return true
		}
	}
	return i.enabledTools[name]
}

// GetEnabledTools returns the ordered list of tool names that are currently
// configured to enter the intercept rule system. When the setting has never been
// saved the hard-coded default list is returned.
func (i *Interceptor) GetEnabledTools() ([]string, error) {
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return nil, err
	}
	if !ok {
		out := make([]string, len(defaultEnabledTools))
		copy(out, defaultEnabledTools)
		return out, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(val), &names); err != nil {
		return []string{}, nil
	}
	return names, nil
}

// SetEnabledTools persists the list of tool names that should enter the intercept
// rule system, then invalidates the cache so the next call picks up the new list.
func (i *Interceptor) SetEnabledTools(tools []string) error {
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := i.db.SetSetting("intercept_enabled_tools", string(b)); err != nil {
		return err
	}
	i.Invalidate()
	return nil
}

// Decision is the outcome of a rule or model review.
type Decision struct {
	ModelInput       json.RawMessage
	ModelInputDigest string
	ModelFallback    bool
	RuleName         string
	ConfigDigest     string
	ProfileID        int64
	Action           string // "allow" | "deny" | "ask"
	Message          string
	RuleID           int64
	TimeoutEnabled   bool
	TimeoutSeconds   int
	TimeoutAction    string // "deny" | "allow"
}

const (
	settingJudgeEnabled          = "llm_judge_enabled"
	settingJudgeProfileID        = "llm_judge_profile_id"
	settingJudgePrompt           = "llm_judge_prompt"
	settingJudgeTimeoutSecs      = "llm_judge_timeout_seconds"
	settingJudgeFailAction       = "llm_judge_fail_action"
	settingJudgeAskTimeoutSecs   = "llm_judge_ask_timeout_seconds"
	settingJudgeAskTimeoutAction = "llm_judge_ask_timeout_action"
)

const (
	defaultJudgeTimeoutSecs      = 15
	defaultJudgeFailAction       = "ask"
	defaultJudgeAskTimeoutSecs   = 300
	defaultJudgeAskTimeoutAction = "deny"
)

// JudgeConfig is the resolved fallback-judge configuration. FailAction is
// intentionally restricted to ask or deny: provider failures must never allow.
type JudgeConfig struct {
	Enabled           bool   `json:"enabled"`
	ProfileID         int64  `json:"profile_id"`
	Prompt            string `json:"prompt"`
	TimeoutSeconds    int    `json:"timeout_seconds"`
	FailAction        string `json:"fail_action"`
	AskTimeoutSeconds int    `json:"ask_timeout_seconds"`
	AskTimeoutAction  string `json:"ask_timeout_action"`
}

func (i *Interceptor) judgeConfig() JudgeConfig {
	c := JudgeConfig{
		Enabled:           i.db.GetBool(settingJudgeEnabled, false),
		ProfileID:         int64(i.getSettingInt(settingJudgeProfileID, 0)),
		TimeoutSeconds:    i.getSettingInt(settingJudgeTimeoutSecs, defaultJudgeTimeoutSecs),
		FailAction:        i.getSettingChoice(settingJudgeFailAction, defaultJudgeFailAction, "ask", "deny"),
		AskTimeoutSeconds: i.getSettingInt(settingJudgeAskTimeoutSecs, defaultJudgeAskTimeoutSecs),
		// Legacy "allow" values resolve to deny: an approval timeout must
		// never execute the unreviewed tool call.
		AskTimeoutAction: i.getSettingChoice(settingJudgeAskTimeoutAction, defaultJudgeAskTimeoutAction, "deny"),
	}
	if v, ok, _ := i.db.GetSetting(settingJudgePrompt); ok && strings.TrimSpace(v) != "" {
		c.Prompt = v
	} else {
		c.Prompt = DefaultJudgePrompt
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if c.AskTimeoutSeconds <= 0 {
		c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	return c
}

func (i *Interceptor) getSettingInt(key string, def int) int {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func (i *Interceptor) getSettingChoice(key, def string, allowed ...string) string {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	v = strings.TrimSpace(v)
	for _, choice := range allowed {
		if v == choice {
			return v
		}
	}
	return def
}

func (i *Interceptor) GetJudgeConfig() JudgeConfig { return i.judgeConfig() }

// SetJudgeConfig validates and persists judge settings. An empty prompt restores
// the built-in policy. Legacy stored fail_action=allow values resolve to ask.
func (i *Interceptor) SetJudgeConfig(c JudgeConfig) error {
	if err := c.Validate(); err != nil {
		return err
	}
	prompt := ""
	if strings.TrimSpace(c.Prompt) != "" && strings.TrimSpace(c.Prompt) != strings.TrimSpace(DefaultJudgePrompt) {
		prompt = c.Prompt
	}
	values := map[string]string{
		settingJudgeEnabled:          strconv.FormatBool(c.Enabled),
		settingJudgeProfileID:        strconv.FormatInt(c.ProfileID, 10),
		settingJudgeTimeoutSecs:      strconv.Itoa(c.TimeoutSeconds),
		settingJudgeFailAction:       c.FailAction,
		settingJudgeAskTimeoutSecs:   strconv.Itoa(c.AskTimeoutSeconds),
		settingJudgeAskTimeoutAction: c.AskTimeoutAction,
		settingJudgePrompt:           prompt,
	}
	if err := i.db.SetSettings(values); err != nil {
		return fmt.Errorf("save judge settings: %w", err)
	}
	return nil
}

// Judge reviews an unmatched call. Malformed context always asks a human;
// provider errors and malformed verdicts use only the configured ask/deny path.
func (i *Interceptor) Judge(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	if i == nil || i.db == nil {
		return Decision{}, false // dry-run snapshots have no model configuration
	}
	if _, _, err := i.db.GetSetting(settingJudgeEnabled); err != nil {
		return Decision{
			Action: "ask", ModelFallback: true,
			Message:        "judge configuration is unavailable; human approval is required: " + err.Error(),
			TimeoutEnabled: true, TimeoutSeconds: 120, TimeoutAction: "deny",
		}, true
	}
	cfg := i.judgeConfig()
	i.mu.RLock()
	reviewer := i.reviewer
	i.mu.RUnlock()
	if !cfg.Enabled {
		return Decision{}, false
	}
	if reviewer == nil {
		return Decision{
			Action: "ask", ModelFallback: true,
			Message:        "fallback judge is enabled but no reviewer is configured; human approval is required",
			TimeoutEnabled: true, TimeoutSeconds: 120, TimeoutAction: "deny",
		}, true
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
	defer cancel()
	input, contextErr := BuildReviewInput(callCtx, tool, arguments)
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	var out Decision
	var err error
	var modelInput []byte
	if contextErr != nil {
		out = Decision{Action: "ask", ModelFallback: true, Message: "review context is incomplete; human approval is required: " + contextErr.Error()}
	} else {
		modelInput, _ = json.Marshal(input)
		out, err = reviewer(callCtx, cfg.ProfileID, cfg.Prompt, input)
		if err == nil && callCtx.Err() != nil {
			err = callCtx.Err()
		}
	}
	if err != nil {
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "model review failed; applying the fail-safe action: " + err.Error()}
	}
	switch out.Action {
	case "allow", "ask", "deny":
	default:
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "model verdict was unparseable; applying the fail-safe action"}
	}
	out.RuleID = 0
	if len(modelInput) > 0 {
		out.ModelInput = modelInput
		out.ModelInputDigest = digestInput(modelInput)
	}
	if out.ProfileID != 0 {
		cfg.ProfileID = out.ProfileID
	}
	out.ProfileID = cfg.ProfileID
	configJSON, _ := json.Marshal(cfg)
	out.ConfigDigest = digestInput(configJSON)
	if strings.TrimSpace(out.Message) == "" {
		out.Message = "LLM fallback judge verdict: " + out.Action
	}
	if out.Action == "ask" {
		out.TimeoutEnabled = true
		out.TimeoutSeconds = cfg.AskTimeoutSeconds
		out.TimeoutAction = cfg.AskTimeoutAction
	}
	return out, true
}

// Match evaluates the rule list (priority DESC) against a tool call.
// Returns (Decision, true) for the first matching enabled rule, or
// (Decision{}, false) if no rule matches.
func (i *Interceptor) Match(toolName string, input []byte) (Decision, bool) {
	toolName = toolidentity.Canonical(toolName)
	rules, err := i.rules()
	if err != nil {
		return Decision{
			Action: "ask", Message: "could not read interception rules; human approval is required: " + err.Error(),
			TimeoutEnabled: true, TimeoutSeconds: 120, TimeoutAction: "deny",
		}, true
	}
	if len(rules) == 0 {
		return Decision{}, false
	}
	now := time.Now()
	for _, r := range rules {
		if r.ExpiresAt != nil && !r.ExpiresAt.After(now) {
			continue
		}
		if ruleMatches(r, toolName, input) {
			msg := r.Message
			if msg == "" {
				msg = defaultMessage(r.Action, r.Name)
			}
			configJSON, _ := json.Marshal(r.InterceptRule)
			return Decision{
				RuleName:       r.Name,
				ConfigDigest:   digestInput(configJSON),
				Action:         r.Action,
				Message:        msg,
				RuleID:         r.ID,
				TimeoutEnabled: r.TimeoutEnabled,
				TimeoutSeconds: r.TimeoutSeconds,
				TimeoutAction:  r.TimeoutAction,
			}, true
		}
	}
	return Decision{}, false
}

func ruleMatches(r compiledRule, toolName string, input []byte) bool {
	var subject string
	switch r.MatchTarget {
	case "tool_name":
		subject = toolName
	case "tool_input":
		subject = string(input)
	default:
		return false
	}
	if r.MatchType == "regex" {
		return r.re != nil && r.re.MatchString(subject)
	}
	return strings.Contains(subject, r.Pattern)
}

func defaultMessage(action, name string) string {
	switch action {
	case "deny":
		return "interception rule [" + name + "] forbids this tool"
	case "ask":
		return "interception rule [" + name + "] requires user approval — please wait"
	default:
		return ""
	}
}

// Log persists an already-decided rule or model outcome for audit history. It
// is best-effort and never changes the tool decision.
func (i *Interceptor) Log(ctx context.Context, convID int64, dec Decision, toolName string, input []byte, status string) {
	toolName = toolidentity.Canonical(toolName)
	if i == nil || i.db == nil {
		return // dry-run policy snapshots intentionally have no audit database
	}
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, status)
	id, err := i.db.CreateDecidedIntercept(dec.RuleID, convID, taskID, agentName, toolName, input, status, dec.Message, audit)
	if err == nil {
		i.bindResult(ctx, id, audit)
	}
}

// HandleAsk creates a pending approval record and blocks until the user decides
// (via /api/intercept/pending/{id}/decide) or the per-rule timeout elapses.
// Returns true if the user approved.
//
// convID == 0 means no active conversation (background pentest task). The
// pending record is still created (conversation_id = NULL) so the approvals
// page shows it and the sidebar badge lights up. The worker thread blocks just
// like in a chat session — the user must visit the approvals page to unblock it.
func (i *Interceptor) HandleAsk(ctx context.Context, convID int64, dec Decision, toolName string, input []byte) bool {
	toolName = toolidentity.Canonical(toolName)
	ruleID := dec.RuleID
	taskID, agentName := taskInfoFromCtx(ctx)
	taskEmit := taskEmitFromCtx(ctx)

	audit := auditFor(ctx, dec, input, "pending")
	pendingID, err := i.db.CreateInterceptPendingWithAudit(ruleID, convID, taskID, agentName, toolName, input, dec.Message, audit)
	if err != nil {
		return false
	}
	i.bindResult(ctx, pendingID, audit)

	detail, _ := json.Marshal(map[string]any{
		"pending_id": pendingID,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	})
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("tool %s requests approval (#%d)", toolName, pendingID),
		Detail:  string(detail),
	}

	if convID != 0 {
		// Chat session: write inline card to the conversation stream.
		_, _ = i.db.AppendConvActivity(convID, activity)
	} else if taskEmit != nil {
		// Task worker: emit to the exploration activity stream so it appears
		// inline in the session transcript (the emit fn stamps NodeID + Worker).
		taskEmit(activity)
	}

	ch := i.pending.add(pendingID)
	defer i.pending.remove(pendingID)
	// A polling client can decide after INSERT commits but before the channel
	// exists. Re-read after registration so that decision cannot be lost.
	if allowed, decided := i.savedDecision(pendingID, dec.TimeoutAction == "allow"); decided {
		return allowed
	}

	if !dec.TimeoutEnabled {
		// No timeout: wait indefinitely until user decides or worker stops.
		select {
		case allowed := <-ch:
			return allowed
		case <-ctx.Done():
			resolved, err := i.db.ResolveInterceptAudit(pendingID, "denied", "deny", "work was cancelled")
			if err != nil || resolved {
				return false
			}
			allowed, _ := i.savedDecision(pendingID, dec.TimeoutAction == "allow")
			return allowed
		}
	}

	secs := dec.TimeoutSeconds
	if secs <= 0 {
		secs = 60
	}
	timer := time.NewTimer(time.Duration(secs) * time.Second)
	defer timer.Stop()
	select {
	case allowed := <-ch:
		return allowed
	case <-timer.C:
		allowed := dec.TimeoutAction == "allow"
		action := "deny"
		if allowed {
			action = "allow"
		}
		resolved, err := i.db.ResolveInterceptAudit(pendingID, "timeout", action, "approval timed out")
		if err != nil {
			return false
		}
		if !resolved {
			// A human decision won the race; honor it instead of applying the
			// timeout action to an already-settled request.
			allowed, _ := i.savedDecision(pendingID, allowed)
			return allowed
		}
		return allowed
	case <-ctx.Done():
		resolved, err := i.db.ResolveInterceptAudit(pendingID, "denied", "deny", "work was cancelled")
		if err != nil || resolved {
			return false
		}
		allowed, _ := i.savedDecision(pendingID, dec.TimeoutAction == "allow")
		return allowed
	}
}

// savedDecision re-reads a settled request. decided is false while it is still
// pending or cannot be read, in which case the caller must keep waiting or deny.
func (i *Interceptor) savedDecision(pendingID int64, timeoutAllowed bool) (allowed, decided bool) {
	saved, err := i.db.GetInterceptPending(pendingID)
	if err != nil || saved == nil || saved.Status == "pending" {
		return false, false
	}
	return saved.Status == "allowed" || (saved.Status == "timeout" && timeoutAllowed), true
}

var ErrAlreadyDecided = errors.New("intercept request was already decided or does not exist; refresh the records")

// Decide resolves a pending request. Called by the HTTP decide endpoint.
func (i *Interceptor) Decide(pendingID int64, allowed bool) error {
	status := "denied"
	if allowed {
		status = "allowed"
	}
	action, reason := "deny", "human denied execution"
	if allowed {
		action, reason = "allow", "human approved execution"
	}
	resolved, err := i.db.ResolveInterceptAudit(pendingID, status, action, reason)
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	return nil
}
