package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"antifox/db"
	actool "antifox/engine/tool"
)

// concludeGoal records an evidence-backed judgment for one goal. Positive
// (achieved) conclusions auto-approve after server-side validation; negative
// (not_achieved) conclusions are only proposed and wait for operator review.
func (t *ToolSet) concludeGoal() actool.CoreTool {
	return writeTool("conclude_goal",
		"Record an evidence-backed conclusion for one goal. outcome=achieved links confirmed fact/finding evidence and auto-approves the goal after validation; outcome=not_achieved proposes a negative scope conclusion that requires operator approval and does NOT mark the goal done or complete the task. Evidence must be confirmed fact/finding nodes with substantive payloads; not_achieved requires observed (non-inferred) evidence. Budget exhaustion is inconclusive — never use not_achieved for a budget/timeout stop.",
		obj(map[string]any{
			"goal_id":      idp("goal node id"),
			"outcome":      map[string]any{"type": "string", "enum": []string{db.GoalOutcomeAchieved, db.GoalOutcomeNotAchieved}, "description": "achieved (goal proven) or not_achieved (proposed negative conclusion awaiting operator approval)"},
			"reason":       str("why the evidence supports this conclusion"),
			"evidence_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "confirmed fact/finding node ids supporting the conclusion (digests are not evidence; expand a digest to its member ids)"},
			"evidence_id":  idp("single evidence node id convenience field (merged into evidence_ids)"),
		}, "goal_id", "outcome", "evidence_ids"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID      json.RawMessage   `json:"goal_id"`
				Outcome     string            `json:"outcome"`
				Reason      string            `json:"reason"`
				EvidenceIDs []json.RawMessage `json:"evidence_ids"`
				EvidenceID  json.RawMessage   `json:"evidence_id"`
			}
			_ = json.Unmarshal(in, &a)
			goalID := pid(a.GoalID)
			evidence := pidList(a.EvidenceIDs)
			if single := pid(a.EvidenceID); single > 0 {
				evidence = append(evidence, single)
			}
			if goalID <= 0 || len(evidence) == 0 {
				return actool.Errorf("goal_id and at least one evidence id are required"), nil
			}
			c, err := t.proposeGoalConclusion(goalID, a.Outcome, a.Reason, evidence)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if c.Outcome == db.GoalOutcomeNotAchieved {
				return jsonResult(map[string]any{
					"conclusion":      c,
					"state":           c.State,
					"awaiting_review": true,
					"goal_complete":   false,
					"message":         "negative goal conclusion proposed; goal state is unchanged until operator approval",
				})
			}
			completed, detail, err := t.autoCompleteTaskIfEligible(goalID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			msg := fmt.Sprintf("goal %d concluded achieved", goalID)
			if completed {
				msg = fmt.Sprintf("goal %d concluded achieved; all goals concluded — task auto-judged complete", goalID)
			} else if detail != "" {
				msg = fmt.Sprintf("goal %d concluded achieved; task not yet complete: %s", goalID, detail)
			}
			return jsonResult(map[string]any{
				"conclusion":        c,
				"state":             c.State,
				"goal_complete":     true,
				"task_complete":     completed,
				"completion_detail": detail,
				"message":           msg,
			})
		})
}

func (t *ToolSet) effectiveTaskID() (int64, error) {
	if t.taskID > 0 {
		return t.taskID, nil
	}
	if t.ts == nil {
		return 0, fmt.Errorf("exploration store is not initialized")
	}
	var id int64
	err := t.ts.DB().QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL`, t.ts.ID()).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("task context is required for goal conclusions")
	}
	return id, nil
}

func (t *ToolSet) proposeGoalConclusion(goalID int64, outcome, reason string, evidenceIDs []int64) (*db.GoalConclusion, error) {
	if t.ts == nil {
		return nil, fmt.Errorf("exploration store is not initialized")
	}
	taskID, err := t.effectiveTaskID()
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(strings.TrimSpace(outcome), db.GoalOutcomeAchieved) {
		if err := t.checkCoverageBeforeGoalConclusion(goalID); err != nil {
			return nil, err
		}
	}
	return t.ts.DB().ProposeGoalConclusion(taskID, goalID, outcome, reason, t.worker, evidenceIDs)
}

func (t *ToolSet) checkCoverageBeforeGoalConclusion(goalID int64) error {
	if t.ts == nil || t.taskID <= 0 {
		return nil
	}
	totalGoals, unmetOthers, err := t.ts.GoalCompletion(goalID)
	if err != nil {
		return fmt.Errorf("load goals before proof: %w", err)
	}
	if totalGoals > 0 && unmetOthers == 0 {
		if err := t.coverageCompletionError(); err != nil {
			return err
		}
	}
	return nil
}

// autoCompleteTaskIfEligible sets GoalMet only after the DB reports every goal
// has an approved conclusion and the finalization gate (including proof-mode
// deliverables) passes. It never bypasses evidence-based completion.
func (t *ToolSet) autoCompleteTaskIfEligible(goalID int64) (bool, string, error) {
	if t.ts == nil {
		return false, "", nil
	}
	taskID, err := t.effectiveTaskID()
	if err != nil {
		return false, "", nil
	}
	d := t.ts.DB()
	complete, result, pending, err := d.GoalCompletionStatus(taskID)
	if err != nil {
		return false, "", err
	}
	if !complete {
		return false, fmt.Sprintf("%d goal(s) still pending approved conclusions: %v", len(pending), pending), nil
	}
	if err := t.coverageCompletionError(); err != nil {
		return false, err.Error(), nil
	}
	ok, why, err := d.CanFinalizeTask(taskID)
	if err != nil {
		return false, "", err
	}
	if !ok {
		return false, why, nil
	}
	t.GoalMet = true
	t.Reason = fmt.Sprintf("all goals concluded (%s)", result)
	return true, result, nil
}

// proveGoalResult is the shared implementation for the legacy positive
// prove_goal tool. It records an evidence-backed achieved conclusion.
func (t *ToolSet) proveGoalResult(goalID, evidenceID int64, reason string) (actool.Result, error) {
	if t.ts == nil {
		return actool.Errorf("exploration store is not initialized"), nil
	}
	if goalID <= 0 || evidenceID <= 0 {
		return actool.Errorf("goal_id and evidence_id are required"), nil
	}
	goalNode, err := t.ts.GetNode(goalID)
	if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
		return actool.Errorf(fmt.Sprintf("goal_id %d is not a real goal node", goalID)), nil
	}
	evidenceNode, err := t.ts.GetNode(evidenceID)
	if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
		return actool.Errorf(fmt.Sprintf("evidence_id %d must identify a real fact or finding node; expand a digest and use a member id", evidenceID)), nil
	}
	if _, err := t.proposeGoalConclusion(goalID, db.GoalOutcomeAchieved, reason, []int64{evidenceID}); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	completed, detail, err := t.autoCompleteTaskIfEligible(goalID)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if completed {
		return actool.Text(fmt.Sprintf("goal %d marked met; all goals of this task achieved — task auto-judged complete", goalID)), nil
	}
	if detail != "" {
		return actool.Text(fmt.Sprintf("goal %d marked met; task not yet complete: %s", goalID, detail)), nil
	}
	return actool.Text(fmt.Sprintf("goal %d marked met", goalID)), nil
}

// goalMetResult implements goal_met as an evidence-gated final check. It may
// only succeed once every goal has an approved conclusion and all finalization
// gates pass; it never bypasses evidence or dispatches rounds.
func (t *ToolSet) goalMetResult(reason string) (actool.Result, error) {
	if t.ts == nil {
		return actool.Errorf("exploration store is not initialized"), nil
	}
	taskID, taskErr := t.effectiveTaskID()
	if taskErr != nil {
		return actool.Errorf(taskErr.Error()), nil
	}
	d := t.ts.DB()
	ok, why, err := d.CanFinalizeTask(taskID)
	if err != nil {
		return actool.Errorf("goal completion gate failed: " + err.Error()), nil
	}
	if !ok {
		return actool.Errorf("goal_met blocked: evidence-gated completion not satisfied: " + why), nil
	}
	if err := t.coverageCompletionError(); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	_, result, _, err := d.GoalCompletionStatus(taskID)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	t.GoalMet = true
	if reason == "" {
		reason = fmt.Sprintf("all goal conclusions approved (%s)", result)
	}
	t.Reason = reason
	return actool.Text("acknowledged: evidence-gated goals complete"), nil
}
