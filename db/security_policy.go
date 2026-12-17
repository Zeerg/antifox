package db

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"antifox/security/policy"
)

const (
	settingReadOnlyMode      = "security.read_only_mode"
	settingFailClosed        = "security.fail_closed"
	settingRiskEngineEnabled = "security.risk_engine_enabled"
	settingEgressMode        = "security.egress_mode"
	settingEgressAllow       = "security.egress_allow"
)

// RuntimePolicy controls optional runtime enforcement. Defaults preserve normal
// recon: read-only off, risk signals on, and egress recording without a fence.
type RuntimePolicy struct {
	ReadOnlyMode      bool   `json:"read_only_mode"`
	FailClosed        bool   `json:"fail_closed"`
	RiskEngineEnabled bool   `json:"risk_engine_enabled"`
	EgressMode        string `json:"egress_mode"`
	EgressAllow       string `json:"egress_allow"`
}

func DefaultRuntimePolicy() RuntimePolicy {
	return RuntimePolicy{FailClosed: true, RiskEngineEnabled: true, EgressMode: "off"}
}

// LoadRuntimePolicy returns every setting error instead of converting a policy
// store outage into an apparently clean configuration.
func (d *DB) LoadRuntimePolicy() (RuntimePolicy, error) {
	p := DefaultRuntimePolicy()
	for _, item := range []struct {
		key string
		dst *bool
		def bool
	}{{settingReadOnlyMode, &p.ReadOnlyMode, false}, {settingFailClosed, &p.FailClosed, true}, {settingRiskEngineEnabled, &p.RiskEngineEnabled, true}} {
		v, ok, err := d.GetSetting(item.key)
		if err != nil {
			return p, fmt.Errorf("load runtime policy %s: %w", item.key, err)
		}
		if ok {
			b, err := strconv.ParseBool(strings.TrimSpace(v))
			if err != nil {
				return p, fmt.Errorf("load runtime policy %s: invalid boolean %q", item.key, v)
			}
			*item.dst = b
		} else {
			*item.dst = item.def
		}
	}
	for _, item := range []struct {
		key string
		dst *string
	}{{settingEgressMode, &p.EgressMode}, {settingEgressAllow, &p.EgressAllow}} {
		v, ok, err := d.GetSetting(item.key)
		if err != nil {
			return p, fmt.Errorf("load runtime policy %s: %w", item.key, err)
		}
		if ok {
			*item.dst = v
		}
	}
	if p.EgressMode == "" {
		p.EgressMode = "off"
	}
	if p.EgressMode != "off" && p.EgressMode != "enforce" {
		return p, fmt.Errorf("load runtime policy: invalid egress mode %q", p.EgressMode)
	}
	if _, err := policy.ParseScopeAllowlist(p.EgressAllow); err != nil {
		return p, fmt.Errorf("load runtime policy: %w", err)
	}
	if !p.FailClosed {
		return p, fmt.Errorf("load runtime policy: fail_closed must remain enabled")
	}
	return p, nil
}

func (d *DB) GetRuntimePolicy() RuntimePolicy {
	p, err := d.LoadRuntimePolicy()
	if err != nil {
		// UI reads remain available during a backend error. Enforcement uses
		// LoadRuntimePolicy directly and fails closed where required.
		return DefaultRuntimePolicy()
	}
	return p
}

func ValidateRuntimePolicy(p RuntimePolicy) error {
	if p.EgressMode != "off" && p.EgressMode != "enforce" {
		return fmt.Errorf("egress_mode must be off or enforce")
	}
	if !p.FailClosed {
		return fmt.Errorf("fail_closed must remain enabled")
	}
	_, err := policy.ParseScopeAllowlist(p.EgressAllow)
	return err
}

func (d *DB) SetRuntimePolicy(p RuntimePolicy) error {
	if err := ValidateRuntimePolicy(p); err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin runtime policy update: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	values := map[string]string{
		settingReadOnlyMode: strconv.FormatBool(p.ReadOnlyMode), settingFailClosed: strconv.FormatBool(p.FailClosed),
		settingRiskEngineEnabled: strconv.FormatBool(p.RiskEngineEnabled), settingEgressMode: p.EgressMode, settingEgressAllow: strings.TrimSpace(p.EgressAllow),
	}
	for key, value := range values {
		if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`, key, value); err != nil {
			return fmt.Errorf("save runtime policy %s: %w", key, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit runtime policy: %w", err)
	}
	return nil
}

// PolicyDecision is one explainable risk or egress decision.
type PolicyDecision struct {
	ID            int64           `json:"id"`
	TaskID        string          `json:"task_id"`
	AgentName     string          `json:"agent_name"`
	ToolName      string          `json:"tool_name"`
	RiskLevel     string          `json:"risk_level"`
	Confidence    float64         `json:"confidence"`
	Decision      string          `json:"decision"`
	Reason        string          `json:"reason"`
	Signals       json.RawMessage `json:"signals"`
	InputDigest   string          `json:"input_digest"`
	PolicyVersion string          `json:"policy_version"`
	CreatedAt     time.Time       `json:"created_at"`
}

func (d *DB) RecordPolicyDecision(dec PolicyDecision) (int64, error) {
	signals := dec.Signals
	if len(signals) == 0 {
		signals = json.RawMessage("[]")
	}
	if !json.Valid(signals) {
		return 0, fmt.Errorf("policy decision signals are not valid JSON")
	}
	var id int64
	err := d.QueryRow(`INSERT INTO sec_policy_decisions(task_id,agent_name,tool_name,risk_level,confidence,decision,reason,signals,input_digest,policy_version)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`, dec.TaskID, dec.AgentName, dec.ToolName, dec.RiskLevel,
		dec.Confidence, dec.Decision, dec.Reason, []byte(signals), dec.InputDigest, dec.PolicyVersion).Scan(&id)
	return id, err
}

type PolicyDecisionFilter struct {
	TaskID  string
	MinRisk string
	Limit   int
}

var riskOrder = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

func (d *DB) ListPolicyDecisions(f PolicyDecisionFilter) ([]*PolicyDecision, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	where, args := "1=1", []any{}
	if f.TaskID != "" {
		args = append(args, f.TaskID)
		where += fmt.Sprintf(" AND task_id=$%d", len(args))
	}
	if f.MinRisk != "" {
		min, ok := riskOrder[f.MinRisk]
		if !ok {
			return nil, fmt.Errorf("unknown min risk %q", f.MinRisk)
		}
		levels := make([]string, 0, len(riskOrder))
		for level, order := range riskOrder {
			if order >= min {
				levels = append(levels, level)
			}
		}
		args = append(args, levels)
		where += fmt.Sprintf(" AND risk_level=ANY($%d)", len(args))
	}
	args = append(args, limit)
	rows, err := d.Query(`SELECT id,task_id,agent_name,tool_name,risk_level,confidence,decision,reason,signals,input_digest,policy_version,created_at
FROM sec_policy_decisions WHERE `+where+fmt.Sprintf(" ORDER BY id DESC LIMIT $%d", len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*PolicyDecision{}
	for rows.Next() {
		var dec PolicyDecision
		if err := rows.Scan(&dec.ID, &dec.TaskID, &dec.AgentName, &dec.ToolName, &dec.RiskLevel, &dec.Confidence, &dec.Decision, &dec.Reason, &dec.Signals, &dec.InputDigest, &dec.PolicyVersion, &dec.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &dec)
	}
	return out, rows.Err()
}
