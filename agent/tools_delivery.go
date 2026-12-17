package agent

import (
	"context"
	"encoding/json"
	"fmt"

	"antifox/db"
	"antifox/engagement/delivery"
	actool "antifox/engine/tool"
)

// DeliverableSnapshotFunc is the host callback that snapshots/hashes a worker's
// declared source file. The model never supplies a hash or size; only this
// callback's immutable Snapshot is recorded.
type DeliverableSnapshotFunc func(taskID, intentID int64, sourcePath string) (delivery.Snapshot, error)

// WorkspaceDeliverableSnapshotter builds the standard callback backed by the
// engagement/delivery package: source paths resolve inside workspaceRoot and the
// immutable snapshot is written under destinationDir.
func WorkspaceDeliverableSnapshotter(workspaceRoot, destinationDir string) DeliverableSnapshotFunc {
	return func(taskID, intentID int64, sourcePath string) (delivery.Snapshot, error) {
		return delivery.Create(workspaceRoot, sourcePath, destinationDir)
	}
}

// SetDeliverableSnapshotter wires the host snapshot/hash callback used by
// submit_deliverable. When nil, the tool fails safely without recording a
// declaration.
func (t *ToolSet) SetDeliverableSnapshotter(fn DeliverableSnapshotFunc) {
	t.deliverableSnapshot = fn
}

func (t *ToolSet) submitDeliverable() actool.CoreTool {
	return writeTool("submit_deliverable",
		"Declare a finished deliverable file from this worker's intent. Pass only the source_path relative to your intent working directory (or an absolute path inside it); the host snapshots and hashes the actual file — never supply a hash or size. The declaration is unverified until an operator verifies the hash. Requires host snapshot support; fails safely when unavailable.",
		obj(map[string]any{
			"source_path": str("path of the deliverable file relative to your intent working directory (clean path, no traversal)"),
		}, "source_path"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("exploration store is not initialized"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("task context is required for submit_deliverable"), nil
			}
			if t.deliverableSnapshot == nil {
				return actool.Errorf("deliverable snapshot host callback is unavailable; no deliverable was declared"), nil
			}
			var a struct {
				SourcePath string `json:"source_path"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid submit_deliverable input: " + err.Error()), nil
			}
			if a.SourcePath == "" {
				return actool.Errorf("source_path is required"), nil
			}
			intentID := t.ownerNode
			if intentID <= 0 {
				return actool.Errorf("submit_deliverable requires the worker's bound intent"), nil
			}
			intent, err := t.ts.GetNode(intentID)
			if err != nil {
				return actool.Errorf("load bound intent: " + err.Error()), nil
			}
			if intent == nil || intent.Kind != db.KindIntent {
				return actool.Errorf("submit_deliverable is bound to the worker's intent; caller-supplied intents are not accepted"), nil
			}
			snap, err := t.deliverableSnapshot(t.taskID, intentID, a.SourcePath)
			if err != nil {
				return actool.Errorf("snapshot deliverable: " + err.Error()), nil
			}
			dl, err := t.ts.DB().DeclareDeliverableWithSnapshot(t.taskID, intentID, snap.SourcePath, t.worker, snap.Size, snap.SHA256, snap.StoredPath, snap.Size, snap.SHA256)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"deliverable": dl,
				"snapshot":    snap,
				"message":     fmt.Sprintf("deliverable declared (id=%d, status=unverified); awaiting operator hash verification", dl.ID),
			})
		})
}
