package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"
)

const (
	GoalOutcomeAchieved    = "achieved"
	GoalOutcomeNotAchieved = "not_achieved"

	GoalConclusionProposed = "proposed"
	GoalConclusionApproved = "approved"
	GoalConclusionRejected = "rejected"

	GoalStateNotAchieved = "not_achieved"
)

// GoalConclusion is an evidence-backed judgment about one task goal. Positive
// (achieved) conclusions auto-approve after validation; negative
// (not_achieved) conclusions remain proposed until an operator reviews them.
type GoalConclusion struct {
	ID               int64                    `json:"id"`
	TaskID           int64                    `json:"task_id"`
	ExplorationID    int64                    `json:"exploration_id"`
	GoalNodeID       int64                    `json:"goal_node_id"`
	Outcome          string                   `json:"outcome"`
	Reason           string                   `json:"reason"`
	State            string                   `json:"state"`
	Proposer         string                   `json:"proposer"`
	Reviewer         string                   `json:"reviewer,omitempty"`
	ReviewNote       string                   `json:"review_note,omitempty"`
	EvidenceSnapshot json.RawMessage          `json:"evidence_snapshot,omitempty"`
	CreatedAt        time.Time                `json:"created_at"`
	ReviewedAt       *time.Time               `json:"reviewed_at,omitempty"`
	Evidence         []GoalConclusionEvidence `json:"evidence,omitempty"`
}

// GoalConclusionEvidence is the immutable evidence version captured when a
// conclusion was proposed.
type GoalConclusionEvidence struct {
	ConclusionID    int64           `json:"conclusion_id"`
	EvidenceNodeID  int64           `json:"evidence_node_id"`
	ContentVersion  int             `json:"content_version"`
	PayloadSnapshot json.RawMessage `json:"payload_snapshot"`
}

// EvidenceSnapshotEntry is the compact representation stored in the conclusion
// header's evidence_snapshot JSONB column.
type EvidenceSnapshotEntry struct {
	EvidenceNodeID  int64           `json:"evidence_node_id"`
	ContentVersion  int             `json:"content_version"`
	PayloadSnapshot json.RawMessage `json:"payload_snapshot"`
}

type sqlQueryer interface {
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
}

func payloadSubstantive(raw []byte) bool {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	nonBlank := func(v any) bool {
		s, ok := v.(string)
		return ok && strings.TrimSpace(s) != ""
	}
	for _, key := range []string{"summary", "detail", "evidence", "poc", "title", "description", "request", "response"} {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		if nonBlank(v) {
			return true
		}
		if nested, ok := v.(map[string]any); ok {
			for _, nk := range []string{"poc", "request", "response", "summary", "detail"} {
				if nonBlank(nested[nk]) {
					return true
				}
			}
		}
	}
	return false
}

func evidenceObserved(kind string, raw []byte) bool {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	confidence := ""
	if v, ok := m["confidence"].(string); ok {
		confidence = strings.ToLower(strings.TrimSpace(v))
	}
	if confidence != "" {
		return confidence == "observed"
	}
	// Findings are only ever recorded in the confirmed state after a real
	// observation; facts must explicitly carry confidence=observed for a
	// negative conclusion.
	return kind == KindFinding
}

func jsonPayloadsEqual(a, b []byte) bool {
	var va, vb any
	if json.Unmarshal(a, &va) != nil || json.Unmarshal(b, &vb) != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

const goalConclusionCols = `id, task_id, exploration_id, goal_node_id, outcome, reason, state,
 COALESCE(proposer,''), COALESCE(reviewer,''), COALESCE(review_note,''),
 COALESCE(evidence_snapshot,'[]'::jsonb), created_at, reviewed_at`

func scanGoalConclusion(sc interface{ Scan(...any) error }) (*GoalConclusion, error) {
	var (
		c          GoalConclusion
		evidence   []byte
		reviewedAt sql.NullTime
	)
	if err := sc.Scan(&c.ID, &c.TaskID, &c.ExplorationID, &c.GoalNodeID, &c.Outcome,
		&c.Reason, &c.State, &c.Proposer, &c.Reviewer, &c.ReviewNote,
		&evidence, &c.CreatedAt, &reviewedAt); err != nil {
		return nil, err
	}
	if len(evidence) > 0 {
		c.EvidenceSnapshot = json.RawMessage(evidence)
	}
	if reviewedAt.Valid {
		t := reviewedAt.Time
		c.ReviewedAt = &t
	}
	return &c, nil
}

func loadConclusionEvidence(q sqlQueryer, conclusionID int64) ([]GoalConclusionEvidence, error) {
	rows, err := q.Query(`SELECT conclusion_id, evidence_node_id, content_version, payload_snapshot
FROM task_goal_conclusion_evidence WHERE conclusion_id=$1 ORDER BY evidence_node_id`, conclusionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GoalConclusionEvidence{}
	for rows.Next() {
		var (
			e       GoalConclusionEvidence
			payload []byte
		)
		if err := rows.Scan(&e.ConclusionID, &e.EvidenceNodeID, &e.ContentVersion, &payload); err != nil {
			return nil, err
		}
		e.PayloadSnapshot = json.RawMessage(payload)
		out = append(out, e)
	}
	return out, rows.Err()
}

func lockTaskForMutation(tx *sql.Tx, taskID int64) (expID int64, completionID string, err error) {
	err = tx.QueryRow(`SELECT exploration_id, COALESCE(completion_id,'')
FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&expID, &completionID)
	if err == sql.ErrNoRows {
		return 0, "", fmt.Errorf("task %d not found", taskID)
	}
	return expID, completionID, err
}

// ProposeGoalConclusion validates evidence and records an evidence-backed
// conclusion for one goal. Achieved conclusions are auto-approved (setting the
// goal met) only after all evidence validation passes. Negative conclusions stay
// proposed and never mutate goal state or task completion.
func (d *DB) ProposeGoalConclusion(taskID, goalID int64, outcome, reason, proposer string, evidenceIDs []int64) (*GoalConclusion, error) {
	outcome = strings.ToLower(strings.TrimSpace(outcome))
	if outcome != GoalOutcomeAchieved && outcome != GoalOutcomeNotAchieved {
		return nil, fmt.Errorf("invalid goal conclusion outcome %q (want achieved or not_achieved)", outcome)
	}
	proposer = strings.TrimSpace(proposer)
	if proposer == "" {
		proposer = "agent"
	}
	if len(evidenceIDs) == 0 {
		return nil, fmt.Errorf("goal conclusion requires at least one evidence node")
	}
	// Deduplicate preserving request order; reject non-positive ids.
	seen := map[int64]bool{}
	ids := make([]int64, 0, len(evidenceIDs))
	for _, id := range evidenceIDs {
		if id <= 0 {
			return nil, fmt.Errorf("invalid evidence node id %d", id)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	expID, completionID, err := lockTaskForMutation(tx, taskID)
	if err != nil {
		return nil, err
	}
	if completionID != "" {
		return nil, fmt.Errorf("task %d already has a completion manifest", taskID)
	}
	if err := lockExplorationGraph(tx, expID); err != nil {
		return nil, err
	}

	var goalExp int64
	var goalKind, goalState string
	err = tx.QueryRow(`SELECT exploration_id, kind, COALESCE(state,'')
FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 FOR UPDATE`, goalID, expID).Scan(&goalExp, &goalKind, &goalState)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("goal %d does not belong to task %d", goalID, taskID)
	}
	if err != nil {
		return nil, err
	}
	if goalKind != KindGoal {
		return nil, fmt.Errorf("node %d is a %q node, not a goal", goalID, goalKind)
	}

	var activeID int64
	err = tx.QueryRow(`SELECT id FROM task_goal_conclusions
WHERE goal_node_id=$1 AND state IN ('proposed','approved') LIMIT 1`, goalID).Scan(&activeID)
	if err == nil {
		return nil, fmt.Errorf("goal %d already has an active conclusion %d", goalID, activeID)
	}
	if err != sql.ErrNoRows {
		return nil, err
	}

	type evidenceRow struct {
		ID      int64
		Kind    string
		Version int
		Payload []byte
	}
	evRows := make([]evidenceRow, 0, len(ids))
	snapshots := make([]EvidenceSnapshotEntry, 0, len(ids))
	for _, evidenceID := range ids {
		var (
			kind    string
			state   string
			version int
			payload []byte
		)
		err := tx.QueryRow(`SELECT kind, COALESCE(state,''), COALESCE(content_version,0), payload
FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, evidenceID, expID).Scan(&kind, &state, &version, &payload)
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("evidence node %d does not belong to task %d", evidenceID, taskID)
		}
		if err != nil {
			return nil, err
		}
		if kind != KindFact && kind != KindFinding {
			return nil, fmt.Errorf("evidence_id %d must identify a real fact or finding node (got %q)", evidenceID, kind)
		}
		if state != "confirmed" {
			return nil, fmt.Errorf("evidence node %d is not confirmed (state=%q)", evidenceID, state)
		}
		if !payloadSubstantive(payload) {
			return nil, fmt.Errorf("evidence node %d has an empty or non-substantive payload", evidenceID)
		}
		if outcome == GoalOutcomeNotAchieved && !evidenceObserved(kind, payload) {
			return nil, fmt.Errorf("not_achieved conclusion requires observed (non-inferred) evidence; node %d is inferred or lacks observed confidence", evidenceID)
		}
		copied := append([]byte(nil), payload...)
		evRows = append(evRows, evidenceRow{ID: evidenceID, Kind: kind, Version: version, Payload: copied})
		snapshots = append(snapshots, EvidenceSnapshotEntry{EvidenceNodeID: evidenceID, ContentVersion: version, PayloadSnapshot: copied})
	}

	snapshotRaw, err := json.Marshal(snapshots)
	if err != nil {
		return nil, err
	}

	state := GoalConclusionProposed
	reviewer := ""
	var reviewed interface{}
	if outcome == GoalOutcomeAchieved {
		state = GoalConclusionApproved
		reviewer = proposer
		reviewed = time.Now().UTC()
	}
	var c *GoalConclusion
	if reviewed == nil {
		c, err = scanGoalConclusion(tx.QueryRow(`INSERT INTO task_goal_conclusions
(task_id, exploration_id, goal_node_id, outcome, reason, state, proposer, evidence_snapshot)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
RETURNING `+goalConclusionCols,
			taskID, expID, goalID, outcome, reason, state, proposer, string(snapshotRaw)))
	} else {
		c, err = scanGoalConclusion(tx.QueryRow(`INSERT INTO task_goal_conclusions
(task_id, exploration_id, goal_node_id, outcome, reason, state, proposer, reviewer, evidence_snapshot, reviewed_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,now())
RETURNING `+goalConclusionCols,
			taskID, expID, goalID, outcome, reason, state, proposer, reviewer, string(snapshotRaw)))
	}
	if err != nil {
		return nil, fmt.Errorf("insert goal conclusion: %w", err)
	}
	for _, ev := range evRows {
		if _, err := tx.Exec(`INSERT INTO task_goal_conclusion_evidence
(conclusion_id, evidence_node_id, content_version, payload_snapshot)
VALUES ($1,$2,$3,$4)`, c.ID, ev.ID, ev.Version, string(ev.Payload)); err != nil {
			return nil, fmt.Errorf("insert conclusion evidence %d: %w", ev.ID, err)
		}
	}
	if outcome == GoalOutcomeAchieved {
		res, err := tx.Exec(`UPDATE exploration_nodes
SET state='met', content_version=content_version+1
WHERE id=$1 AND exploration_id=$2 AND kind='goal'`, goalID, expID)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil, fmt.Errorf("goal %d could not be marked met", goalID)
		}
		for _, ev := range evRows {
			if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, expID, ev.ID, RelProves, goalID); err != nil {
				return nil, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	c.Evidence = make([]GoalConclusionEvidence, 0, len(evRows))
	for _, ev := range evRows {
		c.Evidence = append(c.Evidence, GoalConclusionEvidence{
			ConclusionID: c.ID, EvidenceNodeID: ev.ID, ContentVersion: ev.Version, PayloadSnapshot: json.RawMessage(ev.Payload),
		})
	}
	return c, nil
}

// ListGoalConclusions returns every goal conclusion recorded for a task in id
// order, each populated with its immutable evidence snapshot rows.
func (d *DB) ListGoalConclusions(taskID int64) ([]GoalConclusion, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("task id is required")
	}
	rows, err := d.Query(`SELECT `+goalConclusionCols+`
FROM task_goal_conclusions WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	out := []GoalConclusion{}
	for rows.Next() {
		c, err := scanGoalConclusion(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, *c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for i := range out {
		evidence, err := loadConclusionEvidence(d, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].Evidence = evidence
	}
	return out, nil
}

// ReviewGoalConclusion approves or rejects a proposed negative conclusion.
// Approval revalidates the evidence snapshots (state and content_version) before
// setting the goal state to not_achieved; rejection leaves the goal open.
func (d *DB) ReviewGoalConclusion(taskID, conclusionID int64, approve bool, reviewer, note string) (*GoalConclusion, error) {
	reviewer = strings.TrimSpace(reviewer)
	if reviewer == "" {
		return nil, fmt.Errorf("reviewer identity is required")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	expID, completionID, err := lockTaskForMutation(tx, taskID)
	if err != nil {
		return nil, err
	}
	if completionID != "" {
		return nil, fmt.Errorf("task %d already has a completion manifest", taskID)
	}
	if err := lockExplorationGraph(tx, expID); err != nil {
		return nil, err
	}

	c, err := scanGoalConclusion(tx.QueryRow(`SELECT `+goalConclusionCols+`
FROM task_goal_conclusions WHERE id=$1 AND task_id=$2 AND exploration_id=$3 FOR UPDATE`,
		conclusionID, taskID, expID))
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("goal conclusion %d not found for task %d", conclusionID, taskID)
	}
	if err != nil {
		return nil, err
	}
	if c.Outcome != GoalOutcomeNotAchieved {
		return nil, fmt.Errorf("only proposed not_achieved conclusions require review (conclusion %d is %s/%s)", c.ID, c.Outcome, c.State)
	}
	if c.State != GoalConclusionProposed {
		return nil, fmt.Errorf("goal conclusion %d is already %s", c.ID, c.State)
	}

	evidence, err := loadConclusionEvidence(tx, c.ID)
	if err != nil {
		return nil, err
	}
	if len(evidence) == 0 {
		return nil, fmt.Errorf("goal conclusion %d has no evidence snapshot", c.ID)
	}
	for _, ev := range evidence {
		var (
			kind    string
			state   string
			version int
			payload []byte
		)
		err := tx.QueryRow(`SELECT kind, COALESCE(state,''), COALESCE(content_version,0), payload
FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, ev.EvidenceNodeID, expID).Scan(&kind, &state, &version, &payload)
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("evidence node %d no longer exists; conclusion approval blocked", ev.EvidenceNodeID)
		}
		if err != nil {
			return nil, err
		}
		if kind != KindFact && kind != KindFinding {
			return nil, fmt.Errorf("evidence node %d is no longer a fact/finding; conclusion approval blocked", ev.EvidenceNodeID)
		}
		if state != "confirmed" {
			return nil, fmt.Errorf("evidence node %d is not confirmed (state=%q); conclusion approval blocked", ev.EvidenceNodeID, state)
		}
		if version != ev.ContentVersion {
			return nil, fmt.Errorf("evidence node %d content_version changed from %d to %d; conclusion approval blocked", ev.EvidenceNodeID, ev.ContentVersion, version)
		}
		if !jsonPayloadsEqual(payload, ev.PayloadSnapshot) {
			return nil, fmt.Errorf("evidence node %d payload changed since proposal; conclusion approval blocked", ev.EvidenceNodeID)
		}
	}

	nextState := GoalConclusionRejected
	if approve {
		nextState = GoalConclusionApproved
	}
	c, err = scanGoalConclusion(tx.QueryRow(`UPDATE task_goal_conclusions
SET state=$2, reviewer=$3, review_note=$4, reviewed_at=now()
WHERE id=$1 RETURNING `+goalConclusionCols, c.ID, nextState, reviewer, note))
	if err != nil {
		return nil, err
	}
	if approve {
		res, err := tx.Exec(`UPDATE exploration_nodes
SET state='not_achieved', content_version=content_version+1
WHERE id=$1 AND exploration_id=$2 AND kind='goal'`, c.GoalNodeID, expID)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil, fmt.Errorf("goal %d could not be marked not_achieved", c.GoalNodeID)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	c.Evidence = evidence
	return c, nil
}

func goalCompletionStatusQ(q sqlQueryer, taskID int64) (complete bool, result string, pending []int64, err error) {
	var expID int64
	var mode string
	err = q.QueryRow(`SELECT exploration_id, COALESCE(task_mode,'pentest')
FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&expID, &mode)
	if err == sql.ErrNoRows {
		return false, "", nil, fmt.Errorf("task %d not found", taskID)
	}
	if err != nil {
		return false, "", nil, err
	}
	rows, err := q.Query(`SELECT id, COALESCE(state,'') FROM exploration_nodes
WHERE exploration_id=$1 AND kind='goal' ORDER BY id`, expID)
	if err != nil {
		return false, "", nil, err
	}
	type goalInfo struct {
		id    int64
		state string
	}
	var goals []goalInfo
	for rows.Next() {
		var g goalInfo
		if err := rows.Scan(&g.id, &g.state); err != nil {
			rows.Close()
			return false, "", nil, err
		}
		goals = append(goals, g)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, "", nil, err
	}
	rows.Close()
	pending = []int64{}
	if len(goals) == 0 {
		return false, "", pending, nil
	}
	achieved, notAchieved := 0, 0
	for _, goal := range goals {
		goalID := goal.id
		var outcome string
		err := q.QueryRow(`SELECT outcome FROM task_goal_conclusions
WHERE task_id=$1 AND goal_node_id=$2 AND state='approved'
ORDER BY id DESC LIMIT 1`, taskID, goalID).Scan(&outcome)
		if err == sql.ErrNoRows {
			// Legacy read-compatibility: pre-conclusion tasks (legacy/pentest)
			// may have goal nodes already marked met without a conclusion row.
			// Proof tasks always require an explicit approved conclusion, and a
			// proposed conclusion still awaits operator review.
			if mode != TaskModeProof && goal.state == "met" {
				var hasProposed bool
				if perr := q.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_goal_conclusions
WHERE task_id=$1 AND goal_node_id=$2 AND state='proposed')`, taskID, goalID).Scan(&hasProposed); perr != nil {
					return false, "", nil, perr
				}
				if !hasProposed {
					achieved++
					continue
				}
			}
			pending = append(pending, goalID)
			continue
		}
		if err != nil {
			return false, "", nil, err
		}
		switch outcome {
		case GoalOutcomeAchieved:
			achieved++
		case GoalOutcomeNotAchieved:
			notAchieved++
		default:
			pending = append(pending, goalID)
		}
	}
	if len(pending) > 0 {
		return false, "", pending, nil
	}
	switch {
	case achieved == len(goals):
		result = GoalOutcomeAchieved
	case notAchieved == len(goals):
		result = GoalOutcomeNotAchieved
	default:
		result = "mixed"
	}
	return true, result, pending, nil
}

// GoalCompletionStatus requires every goal of the task to have an approved
// achieved or not_achieved conclusion. Results are achieved, not_achieved, or
// mixed; goals with no approved conclusion (including proposed negatives) are
// returned as pending. For legacy/pentest tasks, an existing exploration goal
// node in state='met' counts as achieved even without a conclusion row; proof
// tasks always require explicit approved conclusions.
func (d *DB) GoalCompletionStatus(taskID int64) (complete bool, result string, pending []int64, err error) {
	return goalCompletionStatusQ(d, taskID)
}

func canFinalizeTaskQ(q sqlQueryer, taskID int64) (bool, string, error) {
	var mode string
	var completionID string
	err := q.QueryRow(`SELECT COALESCE(task_mode,'pentest'), COALESCE(completion_id,'')
FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&mode, &completionID)
	if err == sql.ErrNoRows {
		return false, "task not found", nil
	}
	if err != nil {
		return false, "", err
	}
	if completionID != "" {
		return false, "task completion manifest already exists", nil
	}
	complete, _, pending, err := goalCompletionStatusQ(q, taskID)
	if err != nil {
		return false, "", err
	}
	if !complete {
		if len(pending) == 0 {
			return false, "task has no goals to conclude", nil
		}
		var proposedGoals []int64
		rows, err := q.Query(`SELECT DISTINCT goal_node_id FROM task_goal_conclusions
WHERE task_id=$1 AND state='proposed' ORDER BY goal_node_id`, taskID)
		if err != nil {
			return false, "", err
		}
		proposedSet := map[int64]bool{}
		for rows.Next() {
			var gid int64
			if err := rows.Scan(&gid); err != nil {
				rows.Close()
				return false, "", err
			}
			proposedSet[gid] = true
			proposedGoals = append(proposedGoals, gid)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return false, "", err
		}
		rows.Close()
		var awaiting, missing []int64
		for _, gid := range pending {
			if proposedSet[gid] {
				awaiting = append(awaiting, gid)
			} else {
				missing = append(missing, gid)
			}
		}
		reason := ""
		if len(missing) > 0 {
			reason = fmt.Sprintf("goals without an approved conclusion: %v", missing)
		}
		if len(awaiting) > 0 {
			if reason != "" {
				reason += "; "
			}
			reason += fmt.Sprintf("awaiting operator approval for proposed conclusion(s) on goals %v", awaiting)
		}
		return false, reason, nil
	}
	if mode == TaskModeProof {
		rows, err := q.Query(`SELECT id, source_path, sha256, verification_status, COALESCE(verified_sha256,'')
FROM task_deliverables WHERE task_id=$1 ORDER BY id`, taskID)
		if err != nil {
			return false, "", err
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			var (
				id         int64
				sourcePath string
				declared   string
				status     string
				verified   string
			)
			if err := rows.Scan(&id, &sourcePath, &declared, &status, &verified); err != nil {
				return false, "", err
			}
			count++
			switch status {
			case "verified":
				if verified == "" || verified != declared {
					return false, fmt.Sprintf("deliverable %d (%s): verified hash no longer matches declared hash", id, sourcePath), nil
				}
			case "rejected":
				return false, fmt.Sprintf("deliverable %d (%s) was rejected", id, sourcePath), nil
			default:
				return false, fmt.Sprintf("deliverable %d (%s) is awaiting verification (status=%s)", id, sourcePath, status), nil
			}
		}
		if err := rows.Err(); err != nil {
			return false, "", err
		}
		if count == 0 {
			return false, "proof task requires at least one declared and verified deliverable", nil
		}
	}
	return true, "", nil
}

// CanFinalizeTask reports whether a task may create its immutable completion
// manifest. It requires every goal to be concluded (with legacy/pentest 'met'
// goal-node read compatibility), no proposed conclusion awaiting approval, and,
// only in proof mode, at least one declared deliverable with every declared
// deliverable verified. Non-proof/legacy/pentest tasks accept zero deliverables
// and do not let unverified or rejected declarations block completion.
func (d *DB) CanFinalizeTask(taskID int64) (bool, string, error) {
	return canFinalizeTaskQ(d, taskID)
}
