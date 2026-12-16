package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Engagement-data reset: wipes everything a task produced (and everything agents
// could read back as context) while keeping platform configuration. A reset is
// requested at runtime but performed at the next boot, before any task, engine
// or proxy state exists — see package resetdata.

const (
	settingResetPending    = "reset.pending"
	settingResetLastResult = "reset.last_result"
)

// ResetRequest records who asked for a pending reset and when.
type ResetRequest struct {
	By string    `json:"by"`
	At time.Time `json:"at"`
}

// ResetResult is the outcome of the last reset attempt.
type ResetResult struct {
	At    time.Time `json:"at"`
	OK    bool      `json:"ok"`
	Error string    `json:"error"`
}

// engagementTruncate lists tables that are wiped with TRUNCATE. Postgres refuses
// to TRUNCATE a table referenced by a foreign key from a table outside the same
// statement, so every table here is referenced only from tables also listed here.
var engagementTruncate = []string{
	"activity", "exploration_edges", "exploration_anchors", "exploration_nodes",
	"finding_retests", "finding_evidence_bindings", "evidence_snapshots",
	"findings", "finding_enrichment", "finding_evidence", "finding_traffic",
	"conversation_activities", "intercept_pending", "conversations",
	"reports", "knowledge_retrieval_logs", "scheduler_state",
	"assets", "company_scope",
	// Engagement-produced security/observability data. These tables have no
	// foreign keys, so they must be listed explicitly; otherwise old rows
	// survive a reset and are misattributed when task/finding IDs restart.
	"llm_usage", "llm_records", "security_events", "sec_policy_decisions",
	"notification_deliveries", "notification_event_channels", "notification_events", "mcp_stats", "skill_stats",
	"sec_lab_results", "sec_regression_gates", "sec_lab_runs",
}

// engagementDelete lists tables that need DELETE in this order: tasks and
// knowledge_docs reference them, so TRUNCATE would need CASCADE, which would also
// take the global knowledge base. Their id sequences are restarted afterwards.
var engagementDelete = []string{"tasks", "explorations", "companies"}

// EngagementCounts returns row counts for the data a reset deletes, for the
// confirmation dialog.
func (d *DB) EngagementCounts() (map[string]int, error) {
	out := map[string]int{}
	for _, t := range []string{
		"tasks", "findings", "assets", "companies", "conversations", "reports",
		"llm_usage", "llm_records", "security_events", "sec_policy_decisions",
		"notification_events", "notification_deliveries", "mcp_stats", "skill_stats", "sec_lab_runs",
	} {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM ` + t).Scan(&n); err != nil {
			return nil, err
		}
		out[t] = n
	}
	return out, nil
}

// RequestDataReset marks a reset as pending. It is stored in the DB rather than
// as a file in the data dir because the data dir is the agents' working
// directory: a file there could be planted by an agent.
func (d *DB) RequestDataReset(by string) (ResetRequest, error) {
	req := ResetRequest{By: by, At: time.Now().UTC()}
	b, _ := json.Marshal(req)
	return req, d.SetSetting(settingResetPending, string(b))
}

// PendingDataReset returns the pending reset request, or nil if none.
func (d *DB) PendingDataReset() (*ResetRequest, error) {
	v, ok, err := d.GetSetting(settingResetPending)
	if err != nil || !ok {
		return nil, err
	}
	var req ResetRequest
	if err := json.Unmarshal([]byte(v), &req); err != nil {
		return nil, fmt.Errorf("decode %s: %w", settingResetPending, err)
	}
	return &req, nil
}

// LastDataResetResult returns the outcome of the last reset attempt, or nil if
// no reset has run.
func (d *DB) LastDataResetResult() (*ResetResult, error) {
	v, ok, err := d.GetSetting(settingResetLastResult)
	if err != nil || !ok {
		return nil, err
	}
	var res ResetResult
	if err := json.Unmarshal([]byte(v), &res); err != nil {
		return nil, fmt.Errorf("decode %s: %w", settingResetLastResult, err)
	}
	return &res, nil
}

// FailDataReset clears the pending request and records why it failed, so a
// later restart doesn't retry the wipe unexpectedly.
func (d *DB) FailDataReset(cause error) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := finishDataReset(tx, ResetResult{At: time.Now().UTC(), Error: cause.Error()}); err != nil {
		return err
	}
	return tx.Commit()
}

// WipeEngagementData deletes all engagement data in one transaction, restarts
// the id sequences of the wiped tables, and clears the pending request.
// Task-scoped knowledge docs go; the global knowledge base stays.
func (d *DB) WipeEngagementData() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmts := []string{
		`DELETE FROM knowledge_docs WHERE scope='task' OR task_id IS NOT NULL`,
		`TRUNCATE ` + strings.Join(engagementTruncate, ", ") + ` RESTART IDENTITY`,
	}
	for _, t := range engagementDelete {
		stmts = append(stmts,
			`DELETE FROM `+t,
			fmt.Sprintf(`SELECT setval(pg_get_serial_sequence('%s','id'), 1, false)`, t))
	}
	// Retained notification channels are platform configuration, but their
	// task/asset filters point into the engagement namespace. ID sequences are
	// restarted below, so clear and disable those scoped filters rather than
	// letting an old channel match a new task/asset with the same numeric id.
	stmts = append(stmts, `UPDATE notification_channels SET enabled=false,
		filter = jsonb_set(jsonb_set(COALESCE(filter,'{}'::jsonb), '{task_ids}', '[]'::jsonb, true),
			'{asset_ids}', '[]'::jsonb, true)
		WHERE (jsonb_typeof(filter->'task_ids')='array' AND jsonb_array_length(filter->'task_ids')>0)
		   OR (jsonb_typeof(filter->'asset_ids')='array' AND jsonb_array_length(filter->'asset_ids')>0)`)
	// Interval triggers would otherwise keep their old cadence; the scheduler's
	// id watermarks live in scheduler_state, truncated above.
	stmts = append(stmts, `UPDATE agent_triggers SET last_fire=NULL`)
	for _, q := range stmts {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("%s: %w", q, err)
		}
	}
	if err := finishDataReset(tx, ResetResult{At: time.Now().UTC(), OK: true}); err != nil {
		return err
	}
	return tx.Commit()
}

// finishDataReset clears the pending request and stores the result.
func finishDataReset(tx *sql.Tx, res ResetResult) error {
	if _, err := tx.Exec(`DELETE FROM settings WHERE key=$1`, settingResetPending); err != nil {
		return err
	}
	b, _ := json.Marshal(res)
	_, err := tx.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, settingResetLastResult, string(b))
	return err
}
