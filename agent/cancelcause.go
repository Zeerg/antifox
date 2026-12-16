package agent

import (
	"context"
	"errors"
)

// AbortCause names the actor and reason behind an agent run cancellation. The
// code is stable for lifecycle handling; Short and Text are operator-facing.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func abortCause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

var (
	AbortPausedByUser = abortCause("paused_by_user", "Task paused by user",
		"The task control API paused the task. The active planner or worker was cancelled; running intents return to the frontier and resume their persisted transcripts after the task resumes.")
	AbortPausedByOrchestrator = abortCause("paused_by_orchestrator", "Task paused by orchestrator",
		"The orchestration agent paused the task. Running intents return to the frontier and retain their transcripts for continuation.")
	AbortTaskQuarantined = abortCause("task_quarantined", "Task quarantined by security policy",
		"The runtime security policy quarantined the task and cancelled active agent runs. Existing graph writes and transcripts are retained.")
	AbortTaskDeleted = abortCause("task_deleted", "Task deleted",
		"The task is being deleted. Its active agent runs were cancelled and their final results will not be used.")
	AbortGoalMet = abortCause("goal_met", "Goal judged complete",
		"The planner judged the task goal complete and cancelled remaining workers. Their intents are marked stopped rather than failed.")
	AbortProofBudgetExhausted = abortCause("proof_budget_exhausted", "Proof budget exhausted",
		"The proof task consumed its planner-round budget without approved goal conclusions. Remaining runs were cancelled; exhaustion is inconclusive and never a negative goal conclusion.")
	AbortSettleDrainTimeout = abortCause("settle_drain_timeout", "Task settlement drain expired",
		"The task timeout settlement grace period expired, so the engine hard-cancelled remaining runs. Facts and assets already written during settlement are retained.")
	AbortKilledByPlanner = abortCause("killed_by_planner", "Intent stopped by planner",
		"The planner called kill_work for this intent. It is marked stopped and is not automatically reclaimed.")
	AbortWorkPausedByUser = abortCause("work_paused_by_user", "Worker intent paused by user",
		"The user paused this worker intent. Existing graph writes, activity, and the transcript are retained; resume continues the same conversation.")
	AbortWorkCancelledByUser = abortCause("work_cancelled_by_user", "Worker intent cancelled by user",
		"The user cancelled this worker intent. The worker stops before soft or hard delete cleanup begins.")
	AbortWorkFinished = abortCause("work_finished", "Worker run finished",
		"The worker finished and the engine released its context. This is resource cleanup, not an interrupted run.")
	AbortPausedRaceGuard = abortCause("paused_race_guard", "Run blocked by pause race guard",
		"The task was paused between intent claiming and execution, so the engine refused to start a new run and returned the intent to the frontier.")
	AbortRunHardTimeout = abortCause("run_hard_timeout", "Worker hard timeout expired",
		"The worker exceeded its soft wall-clock budget and hard backstop. Inspect the final tool call, which may not have returned.")
	AbortShutdown = abortCause("shutdown", "Server shutting down",
		"The backend is shutting down or restarting. Active runs were interrupted and their intents returned to the frontier with transcripts retained for resume.")
	AbortRunFenced = abortCause("run_fenced", "Execution run fenced",
		"This execution attempt lost its durable lease or task run token to a newer attempt. It stops without mutating the newer run's intent state.")
)

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	cause := context.Cause(ctx)
	if cause == nil {
		return "", "", "", false
	}
	var abort *AbortCause
	if errors.As(cause, &abort) {
		return abort.Code, abort.Short, abort.Text, true
	}
	switch {
	case errors.Is(cause, context.DeadlineExceeded):
		return "deadline_exceeded", "Upstream deadline exceeded",
			"The upstream context reached its deadline without a named cancellation cause: " + cause.Error(), true
	case errors.Is(cause, context.Canceled):
		return "canceled_no_cause", "Cancellation cause not named",
			"The upstream context was cancelled without context.WithCancelCause. Register the cancellation site in agent/cancelcause.go.", true
	default:
		return "other", firstLine(cause.Error(), 80), cause.Error(), true
	}
}
