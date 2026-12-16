package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// IntentCleanup summarizes blackboard records removed by a hard intent delete.
// Global assets and captured traffic are intentionally unaffected.
type IntentCleanup struct {
	Intents    int64 `json:"intents"`
	Facts      int64 `json:"facts"`
	Findings   int64 `json:"findings"`
	Activities int64 `json:"activities"`
}

// SoftDeleteIntent removes an intent from scheduling while retaining the node,
// its transcript, all outputs, and lineage. The caller must stop a running
// worker first so no late write can race the delete.
func (s *ExplorationStore) SoftDeleteIntent(id int64, reason string) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", fmt.Errorf("begin soft delete intent %d: %w", id, err)
	}
	defer tx.Rollback()
	if err := lockExplorationGraph(tx, s.expID); err != nil {
		return "", fmt.Errorf("lock graph for soft delete intent %d: %w", id, err)
	}

	var state string
	var rawPayload []byte
	if err := tx.QueryRow(`SELECT state, payload FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, id, s.expID).Scan(&state, &rawPayload); err != nil {
		if err == sql.ErrNoRows {
			return "", fmt.Errorf("intent %d not found", id)
		}
		return "", fmt.Errorf("lock intent %d for soft delete: %w", id, err)
	}
	if state != "running" && state != "paused" && state != "open" && state != "deleting" {
		return "", fmt.Errorf("%w: intent state %s cannot be deleted", ErrIntentStateConflict, state)
	}
	if _, err := tx.Exec(`UPDATE exploration_nodes
SET state='deleted', delete_reason=$3, completed_at=now(), content_version=content_version+1
WHERE id=$1 AND exploration_id=$2`, id, s.expID, reason); err != nil {
		return "", fmt.Errorf("soft delete intent %d: %w", id, err)
	}
	// A deleted member must not stay hidden behind a derived digest until
	// the next major compaction.
	digestRows, err := tx.Query(`SELECT DISTINCT src_id FROM exploration_edges
		WHERE exploration_id=$1 AND rel=$2 AND dst_id=$3`, s.expID, RelCovers, id)
	if err != nil {
		return "", fmt.Errorf("find digests for soft-deleted intent %d: %w", id, err)
	}
	var digestIDs []int64
	for digestRows.Next() {
		var digestID int64
		if err := digestRows.Scan(&digestID); err != nil {
			digestRows.Close()
			return "", err
		}
		digestIDs = append(digestIDs, digestID)
	}
	digestRows.Close()
	if err := digestRows.Err(); err != nil {
		return "", err
	}
	for _, digestID := range digestIDs {
		if _, err := tx.Exec(`DELETE FROM exploration_edges
			WHERE exploration_id=$1 AND src_id=$2 AND rel=$3`, s.expID, digestID, RelCovers); err != nil {
			return "", fmt.Errorf("remove covers for digest %d: %w", digestID, err)
		}
		if _, err := tx.Exec(`UPDATE exploration_nodes SET state=$1
			WHERE id=$2 AND exploration_id=$3 AND kind=$4`, StateDigestSuperseded, digestID, s.expID, KindDigest); err != nil {
			return "", fmt.Errorf("supersede digest %d: %w", digestID, err)
		}
	}

	var summary string
	var payload map[string]any
	if json.Unmarshal(rawPayload, &payload) == nil {
		summary, _ = payload["summary"].(string)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit soft delete intent %d: %w", id, err)
	}
	return summary, nil
}

// CancelIntent hard-deletes an intent and descendants supported exclusively by
// it. Goals, the origin fact, and nodes shared with any surviving branch remain.
// The caller must stop a running worker before calling this method.
func (s *ExplorationStore) CancelIntent(id int64) (IntentCleanup, error) {
	var out IntentCleanup
	tx, err := s.db.Begin()
	if err != nil {
		return out, fmt.Errorf("begin hard delete intent %d: %w", id, err)
	}
	defer tx.Rollback()
	if err := lockExplorationGraph(tx, s.expID); err != nil {
		return out, fmt.Errorf("lock graph for hard delete intent %d: %w", id, err)
	}

	if err := tx.QueryRow(`SELECT 1 FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, id, s.expID).Scan(new(int)); err != nil {
		if err == sql.ErrNoRows {
			return out, fmt.Errorf("intent %d not found", id)
		}
		return out, fmt.Errorf("lock intent %d for hard delete: %w", id, err)
	}

	kind := map[int64]string{}
	protected := map[int64]bool{}
	nrows, err := tx.Query(`SELECT id, kind, state FROM exploration_nodes WHERE exploration_id=$1`, s.expID)
	if err != nil {
		return out, fmt.Errorf("load nodes for intent %d cleanup: %w", id, err)
	}
	for nrows.Next() {
		var nodeID int64
		var nodeKind, state string
		if err := nrows.Scan(&nodeID, &nodeKind, &state); err != nil {
			nrows.Close()
			return out, err
		}
		kind[nodeID] = nodeKind
		protected[nodeID] = nodeKind == KindGoal || (nodeKind == KindFact && state == StateOrigin)
	}
	if err := nrows.Close(); err != nil {
		return out, err
	}
	if err := nrows.Err(); err != nil {
		return out, err
	}

	parentsOf := map[int64][]int64{}
	downOf := map[int64][]int64{}
	erows, err := tx.Query(`SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=$1`, s.expID)
	if err != nil {
		return out, fmt.Errorf("load edges for intent %d cleanup: %w", id, err)
	}
	for erows.Next() {
		var src, dst int64
		var rel string
		if err := erows.Scan(&src, &rel, &dst); err != nil {
			erows.Close()
			return out, err
		}
		if rel == RelCovers {
			continue
		}
		parentsOf[dst] = append(parentsOf[dst], src)
		if rel == RelYields || rel == RelDerivedFrom {
			downOf[src] = append(downOf[src], dst)
		}
	}
	if err := erows.Close(); err != nil {
		return out, err
	}
	if err := erows.Err(); err != nil {
		return out, err
	}

	remove := map[int64]bool{id: true}
	for changed := true; changed; {
		changed = false
		for src := range remove {
			for _, dst := range downOf[src] {
				if remove[dst] || protected[dst] {
					continue
				}
				exclusive := true
				for _, parent := range parentsOf[dst] {
					if !remove[parent] {
						exclusive = false
						break
					}
				}
				if exclusive {
					remove[dst] = true
					changed = true
				}
			}
		}
	}

	var ids, intentIDs, findingIDs []int64
	for nodeID := range remove {
		ids = append(ids, nodeID)
		switch kind[nodeID] {
		case KindIntent:
			intentIDs = append(intentIDs, nodeID)
			out.Intents++
		case KindFact:
			out.Facts++
		case KindFinding:
			findingIDs = append(findingIDs, nodeID)
			out.Findings++
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	sort.Slice(intentIDs, func(i, j int) bool { return intentIDs[i] < intentIDs[j] })

	for _, intentID := range intentIDs {
		buckets, err := intentTokenRollup(tx, s.expID, intentID)
		if err != nil {
			return out, fmt.Errorf("roll up intent %d token usage: %w", intentID, err)
		}
		res, err := tx.Exec(`DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2`, s.expID, intentID)
		if err != nil {
			return out, fmt.Errorf("delete intent %d activity: %w", intentID, err)
		}
		n, _ := res.RowsAffected()
		out.Activities += n
		for _, bucket := range buckets {
			if _, err := tx.Exec(`INSERT INTO activity(
exploration_id, worker, kind, summary, input_tokens, output_tokens,
cache_read_tokens, cache_write_tokens, created_at)
VALUES ($1,'token-ledger','result',$2,$3,$4,$5,$6,$7)`,
				s.expID, fmt.Sprintf("Token rollup for cancelled intent #%d", intentID),
				bucket.Usage.InputTokens, bucket.Usage.OutputTokens,
				bucket.Usage.CacheReadTokens, bucket.Usage.CacheWriteTokens, bucket.Day); err != nil {
				return out, fmt.Errorf("preserve intent %d token usage: %w", intentID, err)
			}
		}
	}
	for _, findingID := range findingIDs {
		var evidenceCount int
		if err := tx.QueryRow(`SELECT count(*) FROM finding_evidence_bindings WHERE node_id=$1`, findingID).Scan(&evidenceCount); err != nil {
			return out, fmt.Errorf("check immutable evidence for finding node %d: %w", findingID, err)
		}
		if evidenceCount > 0 {
			return out, ErrEvidenceImmutable
		}
		if _, err := tx.Exec(`DELETE FROM findings WHERE node_id=$1`, findingID); err != nil {
			return out, fmt.Errorf("delete standalone finding for node %d: %w", findingID, err)
		}
	}

	// Retire derived digest views that referenced any removed member. Their
	// payload remains for historical inspection, but they no longer hide or
	// claim membership of deleted canonical nodes.
	digestRows, err := tx.Query(`SELECT DISTINCT src_id FROM exploration_edges
		WHERE exploration_id=$1 AND rel=$2 AND dst_id=ANY($3)`, s.expID, RelCovers, ids)
	if err != nil {
		return out, fmt.Errorf("find digests for intent %d cleanup: %w", id, err)
	}
	var digestIDs []int64
	for digestRows.Next() {
		var digestID int64
		if err := digestRows.Scan(&digestID); err != nil {
			digestRows.Close()
			return out, err
		}
		digestIDs = append(digestIDs, digestID)
	}
	digestRows.Close()
	if err := digestRows.Err(); err != nil {
		return out, err
	}
	for _, digestID := range digestIDs {
		if _, err := tx.Exec(`DELETE FROM exploration_edges
			WHERE exploration_id=$1 AND src_id=$2 AND rel=$3`, s.expID, digestID, RelCovers); err != nil {
			return out, fmt.Errorf("remove covers for digest %d: %w", digestID, err)
		}
		if _, err := tx.Exec(`UPDATE exploration_nodes SET state=$1
			WHERE id=$2 AND exploration_id=$3 AND kind=$4`, StateDigestSuperseded, digestID, s.expID, KindDigest); err != nil {
			return out, fmt.Errorf("supersede digest %d: %w", digestID, err)
		}
	}

	var removed int64
	for _, nodeID := range ids {
		res, err := tx.Exec(`DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, nodeID, s.expID)
		if err != nil {
			return out, fmt.Errorf("delete exploration node %d: %w", nodeID, err)
		}
		n, _ := res.RowsAffected()
		removed += n
	}
	if removed != int64(len(ids)) {
		return out, fmt.Errorf("intent %d cleanup changed concurrently", id)
	}
	if err := tx.Commit(); err != nil {
		return out, fmt.Errorf("commit hard delete intent %d: %w", id, err)
	}
	return out, nil
}

type tokenUsageBucket struct {
	Day   time.Time
	Usage TokenUsage
}

// intentTokenRollup captures each completed or interrupted run exactly once
// before its activity rows are removed. Usage events are cumulative within a run.
func intentTokenRollup(tx *sql.Tx, explorationID, intentID int64) ([]tokenUsageBucket, error) {
	rows, err := tx.Query(`SELECT kind, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at
FROM activity
WHERE exploration_id=$1 AND node_id=$2 AND kind IN ('usage','result')
ORDER BY id`, explorationID, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byDay := map[time.Time]TokenUsage{}
	add := func(at time.Time, usage TokenUsage) {
		if usage.InputTokens == 0 && usage.OutputTokens == 0 && usage.CacheReadTokens == 0 && usage.CacheWriteTokens == 0 {
			return
		}
		utc := at.UTC()
		day := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
		total := byDay[day]
		total.InputTokens += usage.InputTokens
		total.OutputTokens += usage.OutputTokens
		total.CacheReadTokens += usage.CacheReadTokens
		total.CacheWriteTokens += usage.CacheWriteTokens
		byDay[day] = total
	}

	var pending TokenUsage
	var pendingAt time.Time
	hasPending := false
	for rows.Next() {
		var activityKind string
		var input, output, read, write sql.NullInt64
		var createdAt time.Time
		if err := rows.Scan(&activityKind, &input, &output, &read, &write, &createdAt); err != nil {
			return nil, err
		}
		current := TokenUsage{InputTokens: int(input.Int64), OutputTokens: int(output.Int64), CacheReadTokens: int(read.Int64), CacheWriteTokens: int(write.Int64)}
		hasCurrent := input.Valid || output.Valid || read.Valid || write.Valid
		if activityKind == "usage" {
			if hasCurrent {
				pending, pendingAt, hasPending = current, createdAt, true
			}
			continue
		}
		if hasCurrent {
			if hasPending {
				if !input.Valid {
					current.InputTokens = pending.InputTokens
				}
				if !output.Valid {
					current.OutputTokens = pending.OutputTokens
				}
				if !read.Valid {
					current.CacheReadTokens = pending.CacheReadTokens
				}
				if !write.Valid {
					current.CacheWriteTokens = pending.CacheWriteTokens
				}
			}
			add(createdAt, current)
		} else if hasPending {
			add(createdAt, pending)
		}
		pending, pendingAt, hasPending = TokenUsage{}, time.Time{}, false
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if hasPending {
		add(pendingAt, pending)
	}

	buckets := make([]tokenUsageBucket, 0, len(byDay))
	for day, usage := range byDay {
		buckets = append(buckets, tokenUsageBucket{Day: day, Usage: usage})
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].Day.Before(buckets[j].Day) })
	return buckets, nil
}
