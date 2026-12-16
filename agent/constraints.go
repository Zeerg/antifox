package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"antifox/db"
	actool "antifox/engine/tool"
)

// constraintBlock is code-owned so DB-edited prompts cannot discard operation
// boundaries. Load failures are explicit and fail toward inaction, not omission.
func constraintBlock(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	rows, err := ts.ListConstraints()
	if err != nil {
		return "\n\n[OPERATION CONSTRAINTS UNAVAILABLE]: the task constraint store could not be loaded (" + err.Error() + "). Do not execute probes, exploitation, writes, or new intents until the operator restores and reviews the constraints."
	}
	var allow, deny []string
	for _, c := range rows {
		text := strings.TrimSpace(c.Text)
		if text == "" {
			continue
		}
		if c.Kind == "allow" {
			allow = append(allow, "- "+text)
		} else {
			deny = append(deny, "- "+text)
		}
	}
	if len(allow) == 0 && len(deny) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[OPERATION CONSTRAINTS — HIGHEST PRIORITY]: Check every intent and every action against these boundaries before proceeding. They override exploration, diversity, and expansion heuristics.")
	if len(allow) > 0 {
		b.WriteString("\nAllowed operations:\n" + strings.Join(allow, "\n"))
	}
	if len(deny) > 0 {
		b.WriteString("\nForbidden operations:\n" + strings.Join(deny, "\n"))
	}
	b.WriteString("\nDiscovering a new host, port, or service does not grant authorization. If it is outside the allowed boundary, record an out-of-scope fact and skip it; do not create an intent or act on it.")
	return b.String()
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"`
}

func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	kind := strings.ToLower(strings.TrimSpace(it.Type))
	if kind == "" {
		kind = "deny"
	}
	return t.ts.AddConstraint(kind, it.Text, t.worker)
}

func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints", "Add structured operation constraints for this task: type=allow defines permitted operations; type=deny forbids operations. Constraints are boundaries, not goals or attack steps. Use concrete hosts, ports, and paths rather than references such as 'current target'. Submit multiple entries in the constraints array; a single entry may use top-level text/type.",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "batch of {text,type} constraints"},
			"text":        str("single self-contained operation constraint"),
			"type":        str("allow or deny; defaults to deny"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints is unavailable: task store is not initialized"), nil
			}
			var a struct {
				Constraints []constraintItem `json:"constraints"`
				constraintItem
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid constraints: " + err.Error()), nil
			}
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, item := range items {
				id, err := t.addOneConstraint(item)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch {
				if msg := errs["0"]; msg != "" {
					return actool.Errorf(msg), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}
