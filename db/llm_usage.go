package db

import (
	"fmt"
	"time"
)

// LLMUsage is the durable, content-free metering record for one provider
// invocation. Failover members are separate invocations; Attempts also counts
// HTTP retries inside the provider SDK.
type LLMUsage struct {
	ID            int64     `json:"id,omitempty"`
	TS            time.Time `json:"ts"`
	TaskID        string    `json:"task_id"`
	ExplorationID int64     `json:"exploration_id"`
	Worker        string    `json:"worker"`
	Model         string    `json:"model"`
	ProfileName   string    `json:"profile_name"`
	LatencyMs     int64     `json:"latency_ms"`
	Attempts      int       `json:"attempts"`
	InputTokens   int       `json:"input_tokens"`
	OutputTokens  int       `json:"output_tokens"`
	CacheRead     int       `json:"cache_read"`
	CacheWrite    int       `json:"cache_write"`
	Status        string    `json:"status"`
}

// InsertLLMUsage appends one usage row. Callers deliberately log rather than
// return this error so an observability outage cannot break model traffic.
func (d *DB) InsertLLMUsage(u *LLMUsage) error {
	if u == nil {
		return fmt.Errorf("insert llm usage: nil record")
	}
	var explorationID any
	if u.ExplorationID > 0 {
		explorationID = u.ExplorationID
	}
	err := d.QueryRow(`
INSERT INTO llm_usage(
    task_id, exploration_id, worker, model, profile_name, latency_ms, attempts,
    input_tokens, output_tokens, cache_read, cache_write, status)
VALUES (NULLIF($1,''),$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11,$12)
RETURNING id`,
		u.TaskID, explorationID, u.Worker, u.Model, u.ProfileName, u.LatencyMs, u.Attempts,
		u.InputTokens, u.OutputTokens, u.CacheRead, u.CacheWrite, u.Status).Scan(&u.ID)
	if err != nil {
		return fmt.Errorf("insert llm usage: %w", err)
	}
	return nil
}

// LLMRecord is an opt-in wire/debug trace. Request and response fields are
// bounded and redacted by llmrec before they reach this package.
type LLMRecord struct {
	ID            int64     `json:"id"`
	TS            time.Time `json:"ts"`
	SessionID     string    `json:"session_id"`
	TaskID        string    `json:"task_id"`
	ExplorationID int64     `json:"exploration_id"`
	Worker        string    `json:"worker"`
	Model         string    `json:"model"`
	ProfileName   string    `json:"profile_name"`
	LatencyMs     int64     `json:"latency_ms"`
	Attempts      int       `json:"attempt_count"`
	HTTPAttempts  string    `json:"http_attempts"`
	InputTokens   int       `json:"input_tokens"`
	OutputTokens  int       `json:"output_tokens"`
	CacheRead     int       `json:"cache_read"`
	CacheWrite    int       `json:"cache_write"`
	Status        string    `json:"status"`
	Error         string    `json:"error,omitempty"`
	RequestBody   string    `json:"request_body"`
	ResponseBody  string    `json:"response_body"`
	RawRequest    string    `json:"raw_request"`
	RawResponse   string    `json:"raw_response"`
	Truncated     bool      `json:"truncated"`
}

// InsertLLMRecord appends a trace and removes older traces beyond maxRows in
// the same transaction. This bounds debug storage without pruning llm_usage.
func (d *DB) InsertLLMRecord(rec *LLMRecord, maxRows int) error {
	if rec == nil {
		return fmt.Errorf("insert llm record: nil record")
	}
	if maxRows < 1 {
		return fmt.Errorf("insert llm record: max rows must be positive")
	}
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("insert llm record: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	var explorationID any
	if rec.ExplorationID > 0 {
		explorationID = rec.ExplorationID
	}
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(731942)`); err != nil {
		return fmt.Errorf("lock llm record retention: %w", err)
	}
	if _, err := tx.Exec(`
INSERT INTO llm_records(
    session_id, task_id, exploration_id, worker, model, profile_name, latency_ms,
    attempt_count, http_attempts, input_tokens, output_tokens, cache_read, cache_write,
    status, error, request_body, response_body, raw_request, raw_response, truncated)
VALUES (
    NULLIF($1,''),NULLIF($2,''),$3,NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,
    $8,$9,$10,$11,$12,$13,$14,NULLIF($15,''),$16,$17,$18,$19,$20)`,
		rec.SessionID, rec.TaskID, explorationID, rec.Worker, rec.Model, rec.ProfileName, rec.LatencyMs,
		rec.Attempts, rec.HTTPAttempts, rec.InputTokens, rec.OutputTokens, rec.CacheRead, rec.CacheWrite,
		rec.Status, rec.Error, rec.RequestBody, rec.ResponseBody, rec.RawRequest, rec.RawResponse, rec.Truncated); err != nil {
		return fmt.Errorf("insert llm record: %w", err)
	}
	if _, err := tx.Exec(`
DELETE FROM llm_records WHERE id IN (
    SELECT id FROM llm_records ORDER BY id DESC OFFSET $1
)`, maxRows); err != nil {
		return fmt.Errorf("prune llm records: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("insert llm record: commit: %w", err)
	}
	return nil
}

// PruneLLMRecords applies a newly lowered retention limit immediately.
func (d *DB) PruneLLMRecords(maxRows int) error {
	if maxRows < 1 {
		return fmt.Errorf("prune llm records: max rows must be positive")
	}
	_, err := d.Exec(`
DELETE FROM llm_records WHERE id IN (
    SELECT id FROM llm_records ORDER BY id DESC OFFSET $1
)`, maxRows)
	if err != nil {
		return fmt.Errorf("prune llm records: %w", err)
	}
	return nil
}

// ListLLMUsage returns recent metering rows, optionally scoped to one task.
func (d *DB) ListLLMUsage(taskID string, limit int, beforeID int64) ([]*LLMUsage, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, ts, COALESCE(task_id,''), COALESCE(exploration_id,0), COALESCE(worker,''),
       COALESCE(model,''), COALESCE(profile_name,''), latency_ms, attempts,
       input_tokens, output_tokens, cache_read, cache_write, status
FROM llm_usage
WHERE ($1='' OR task_id=$1) AND ($2=0 OR id < $2)
ORDER BY id DESC LIMIT $3`, taskID, beforeID, limit)
	if err != nil {
		return nil, fmt.Errorf("list llm usage: %w", err)
	}
	defer rows.Close()
	out := []*LLMUsage{}
	for rows.Next() {
		u := &LLMUsage{}
		if err := rows.Scan(&u.ID, &u.TS, &u.TaskID, &u.ExplorationID, &u.Worker, &u.Model,
			&u.ProfileName, &u.LatencyMs, &u.Attempts, &u.InputTokens, &u.OutputTokens,
			&u.CacheRead, &u.CacheWrite, &u.Status); err != nil {
			return nil, fmt.Errorf("scan llm usage: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ListLLMRecords returns recent wire captures, optionally scoped to one task.
// The response is admin-only at the HTTP layer because it contains raw prompts
// and tool output.
func (d *DB) ListLLMRecords(taskID string, limit int, beforeID int64) ([]*LLMRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, ts, COALESCE(session_id,''), COALESCE(task_id,''), COALESCE(exploration_id,0),
       COALESCE(worker,''), COALESCE(model,''), COALESCE(profile_name,''), latency_ms,
       attempt_count, http_attempts, input_tokens, output_tokens, cache_read, cache_write,
       status, COALESCE(error,''), request_body, response_body, raw_request, raw_response, truncated
FROM llm_records
WHERE ($1='' OR task_id=$1) AND ($2=0 OR id < $2)
ORDER BY id DESC LIMIT $3`, taskID, beforeID, limit)
	if err != nil {
		return nil, fmt.Errorf("list llm records: %w", err)
	}
	defer rows.Close()
	out := []*LLMRecord{}
	for rows.Next() {
		r := &LLMRecord{}
		if err := rows.Scan(&r.ID, &r.TS, &r.SessionID, &r.TaskID, &r.ExplorationID, &r.Worker,
			&r.Model, &r.ProfileName, &r.LatencyMs, &r.Attempts, &r.HTTPAttempts,
			&r.InputTokens, &r.OutputTokens, &r.CacheRead, &r.CacheWrite, &r.Status, &r.Error,
			&r.RequestBody, &r.ResponseBody, &r.RawRequest, &r.RawResponse, &r.Truncated); err != nil {
			return nil, fmt.Errorf("scan llm record: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
