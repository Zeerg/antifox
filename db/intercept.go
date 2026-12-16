package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// InterceptRule is one row of intercept_rules.
type InterceptRule struct {
	ID             int64      `json:"id"`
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
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// InterceptPending is one row of intercept_pending.
type InterceptPending struct {
	ID             int64           `json:"id"`
	RuleID         *int64          `json:"rule_id"`
	ConversationID *int64          `json:"conversation_id"`
	TaskID         *string         `json:"task_id"`
	AgentName      string          `json:"agent_name"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	Status         string          `json:"status"`
	Reason         string          `json:"reason"`
	DecisionSource string          `json:"decision_source"`
	DecidedAt      *time.Time      `json:"decided_at"`
	CreatedAt      time.Time       `json:"created_at"`
}

const interceptRuleCols = `id, name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, expires_at, created_at, updated_at`

func scanInterceptRule(row interface{ Scan(...any) error }) (InterceptRule, error) {
	var r InterceptRule
	err := row.Scan(&r.ID, &r.Name, &r.Enabled, &r.Priority,
		&r.MatchTarget, &r.MatchType, &r.Pattern, &r.Action, &r.Message,
		&r.TimeoutEnabled, &r.TimeoutSeconds, &r.TimeoutAction,
		&r.ExpiresAt, &r.CreatedAt, &r.UpdatedAt)
	if r.Action == "ask" && r.TimeoutEnabled && r.TimeoutAction == "allow" {
		// Legacy fail-open timeout values must not execute unreviewed calls.
		r.TimeoutAction = "deny"
	}
	return r, err
}

// ListInterceptRules returns all rules ordered by priority DESC then id.
func (d *DB) ListInterceptRules() ([]InterceptRule, error) {
	rows, err := d.Query(`SELECT ` + interceptRuleCols + ` FROM intercept_rules ORDER BY priority DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InterceptRule
	for rows.Next() {
		r, err := scanInterceptRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func validateInterceptTimeout(action string, timeoutEnabled bool, timeoutAction string) error {
	if timeoutAction != "" && timeoutAction != "deny" && timeoutAction != "allow" {
		return fmt.Errorf("timeout action must be allow or deny")
	}
	if action == "ask" && timeoutEnabled && timeoutAction != "deny" {
		return fmt.Errorf("approval timeout action must be deny")
	}
	return nil
}

// CreateInterceptRule inserts a new rule. The optional expiry argument keeps
// the original call shape valid while allowing callers to set a temporary rule.
func (d *DB) CreateInterceptRule(name, matchTarget, matchType, pattern, action, message string, priority int, enabled bool, timeoutEnabled bool, timeoutSeconds int, timeoutAction string, expiresAt ...*time.Time) (InterceptRule, error) {
	if err := validateInterceptTimeout(action, timeoutEnabled, timeoutAction); err != nil {
		return InterceptRule{}, err
	}
	var expiry *time.Time
	if len(expiresAt) > 0 {
		expiry = expiresAt[0]
	}
	row := d.QueryRow(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
RETURNING `+interceptRuleCols,
		name, enabled, priority, matchTarget, matchType, pattern, action, message, timeoutEnabled, timeoutSeconds, timeoutAction, expiry)
	return scanInterceptRule(row)
}

// UpdateInterceptRule replaces all editable fields of an existing rule. Omitting
// the optional expiry preserves the original call shape and clears the expiry.
func (d *DB) UpdateInterceptRule(id int64, name, matchTarget, matchType, pattern, action, message string, priority int, enabled bool, timeoutEnabled bool, timeoutSeconds int, timeoutAction string, expiresAt ...*time.Time) (InterceptRule, error) {
	if err := validateInterceptTimeout(action, timeoutEnabled, timeoutAction); err != nil {
		return InterceptRule{}, err
	}
	var expiry *time.Time
	if len(expiresAt) > 0 {
		expiry = expiresAt[0]
	}
	row := d.QueryRow(`
UPDATE intercept_rules
   SET name=$2, enabled=$3, priority=$4, match_target=$5,
       match_type=$6, pattern=$7, action=$8, message=$9,
       timeout_enabled=$10, timeout_seconds=$11, timeout_action=$12,
       expires_at=$13
WHERE id=$1
RETURNING `+interceptRuleCols,
		id, name, enabled, priority, matchTarget, matchType, pattern, action, message, timeoutEnabled, timeoutSeconds, timeoutAction, expiry)
	return scanInterceptRule(row)
}

// DeleteInterceptRule removes a rule.
func (d *DB) DeleteInterceptRule(id int64) error {
	_, err := d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, id)
	return err
}

// ToggleInterceptRule flips the enabled state of a rule.
func (d *DB) ToggleInterceptRule(id int64, enabled bool) error {
	_, err := d.Exec(`UPDATE intercept_rules SET enabled=$2 WHERE id=$1`, id, enabled)
	return err
}

// CreateInterceptPending retains the legacy call shape for non-audited callers.
func (d *DB) CreateInterceptPending(ruleID, convID int64, taskID, agentName, toolName string, input []byte) (int64, error) {
	return d.CreateInterceptPendingWithAudit(ruleID, convID, taskID, agentName, toolName, input, "", nil)
}

// CreateInterceptPendingWithAudit inserts one pending approval and its captured
// review audit. Zero rule/conversation/task identifiers become SQL NULL.
func (d *DB) CreateInterceptPendingWithAudit(ruleID, convID int64, taskID, agentName, toolName string, input []byte, reason string, audit *InterceptAudit) (int64, error) {
	return d.createIntercept(ruleID, convID, taskID, agentName, toolName, input, "pending", reason, audit)
}

// CreateDecidedIntercept records a terminal allow/deny outcome without creating
// work for the human approval queue.
func (d *DB) CreateDecidedIntercept(ruleID, convID int64, taskID, agentName, toolName string, input []byte, status, reason string, audit *InterceptAudit) (int64, error) {
	if status != "allowed" && status != "denied" {
		return 0, fmt.Errorf("invalid decided intercept status %q", status)
	}
	return d.createIntercept(ruleID, convID, taskID, agentName, toolName, input, status, reason, audit)
}

func (d *DB) createIntercept(ruleID, convID int64, taskID, agentName, toolName string, input []byte, status, reason string, audit *InterceptAudit) (int64, error) {
	raw := json.RawMessage(input)
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	var convIDPtr *int64
	if convID != 0 {
		convIDPtr = &convID
	}
	var taskIDPtr *string
	if taskID != "" {
		taskIDPtr = &taskID
	}
	var ruleIDPtr *int64
	if ruleID != 0 {
		ruleIDPtr = &ruleID
	}
	var auditRaw any
	if audit != nil {
		encoded, err := json.Marshal(audit)
		if err != nil {
			return 0, fmt.Errorf("encode intercept audit: %w", err)
		}
		auditRaw = encoded
	}
	decisionSource := "rule"
	if audit != nil && audit.ModelFallback {
		decisionSource = "model"
	}
	var decidedAt any
	if status != "pending" {
		decidedAt = time.Now().UTC()
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decision_source, audit, decided_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id`,
		ruleIDPtr, convIDPtr, taskIDPtr, agentName, toolName, raw, status, reason, decisionSource, auditRaw, decidedAt).Scan(&id)
	return id, err
}

// ResolveIntercept retains the legacy API while settling atomically.
func (d *DB) ResolveIntercept(id int64, status string) (bool, error) {
	action := "deny"
	if status == "allowed" {
		action = "allow"
	}
	return d.ResolveInterceptAudit(id, status, action, "approval settled")
}

// ResolveInterceptAudit settles only a pending row and patches effective-action
// audit fields in the same statement. The first decision always wins.
func (d *DB) ResolveInterceptAudit(id int64, status, action, reason string) (bool, error) {
	execution := "not_executed"
	if action == "allow" {
		execution = "awaiting_result"
	}
	patch, err := json.Marshal(map[string]any{
		"effective_action": action, "decision_reason": reason, "execution_status": execution,
	})
	if err != nil {
		return false, err
	}
	result, err := d.Exec(`UPDATE intercept_pending SET status=$2, decided_at=NOW(), reason=$5,
		audit=CASE WHEN audit IS NULL THEN NULL ELSE audit || $3::jsonb ||
		CASE WHEN $4='allow' AND audit->>'correlation' IS DISTINCT FROM 'exact'
		THEN '{"execution_status":"unknown"}'::jsonb ELSE '{}'::jsonb END END
		WHERE id=$1 AND status='pending'`, id, status, patch, action, reason)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// DecideInterceptPending retains the original API while resolving atomically.
func (d *DB) DecideInterceptPending(id int64, status string) error {
	_, err := d.ResolveIntercept(id, status)
	return err
}

const interceptPendingCols = `id, rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decision_source, decided_at, created_at`

func scanInterceptPending(s interface{ Scan(...any) error }, p *InterceptPending) error {
	return s.Scan(&p.ID, &p.RuleID, &p.ConversationID, &p.TaskID, &p.AgentName,
		&p.ToolName, &p.ToolInput, &p.Status, &p.Reason, &p.DecisionSource, &p.DecidedAt, &p.CreatedAt)
}

// ListPendingIntercepts returns all unresolved approval requests, newest first.
func (d *DB) ListPendingIntercepts() ([]InterceptPending, error) {
	rows, err := d.Query(`SELECT ` + interceptPendingCols + ` FROM intercept_pending WHERE status='pending' ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InterceptPending
	for rows.Next() {
		var p InterceptPending
		if err := scanInterceptPending(rows, &p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetInterceptPending returns one pending record (nil if absent).
func (d *DB) GetInterceptPending(id int64) (*InterceptPending, error) {
	var p InterceptPending
	err := scanInterceptPending(
		d.QueryRow(`SELECT `+interceptPendingCols+` FROM intercept_pending WHERE id=$1`, id),
		&p,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &p, err
}

// InterceptApprovalRow is intercept_pending enriched with conversation and rule info.
type InterceptApprovalRow struct {
	InterceptPending
	ConvTitle    string `json:"conv_title"`
	ConvAgentKey string `json:"conv_agent_key"`
	RuleName     string `json:"rule_name"`
}

func scanInterceptApprovalRow(rows interface{ Scan(...any) error }, r *InterceptApprovalRow) error {
	return rows.Scan(
		&r.ID, &r.RuleID, &r.ConversationID, &r.TaskID, &r.AgentName,
		&r.ToolName, &r.ToolInput, &r.Status, &r.Reason, &r.DecisionSource, &r.DecidedAt, &r.CreatedAt,
		&r.ConvTitle, &r.ConvAgentKey, &r.RuleName,
	)
}

const approvalRowSelect = `
SELECT ip.id, ip.rule_id, ip.conversation_id, ip.task_id, ip.agent_name,
       ip.tool_name, ip.tool_input, ip.status, ip.reason, ip.decision_source, ip.decided_at, ip.created_at,
       COALESCE(c.title,'') AS conv_title,
       COALESCE(c.agent_key,'') AS conv_agent_key,
       COALESCE(ir.name,'') AS rule_name
FROM intercept_pending ip
LEFT JOIN conversations c ON c.id = ip.conversation_id
LEFT JOIN intercept_rules ir ON ir.id = ip.rule_id`

// ListAllIntercepts returns up to limit intercept_pending rows (newest first)
// joined with conversation and rule info.
func (d *DB) ListAllIntercepts(limit int) ([]InterceptApprovalRow, error) {
	rows, err := d.Query(approvalRowSelect+` ORDER BY ip.created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InterceptApprovalRow
	for rows.Next() {
		var r InterceptApprovalRow
		if err := scanInterceptApprovalRow(rows, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListTaskIntercepts returns all intercept_pending rows for a specific task (newest first).
func (d *DB) ListTaskIntercepts(taskID string) ([]InterceptApprovalRow, error) {
	rows, err := d.Query(approvalRowSelect+` WHERE ip.task_id=$1 ORDER BY ip.created_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InterceptApprovalRow
	for rows.Next() {
		var r InterceptApprovalRow
		if err := scanInterceptApprovalRow(rows, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
