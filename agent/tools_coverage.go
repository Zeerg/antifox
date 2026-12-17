package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"antifox/db"
	actool "antifox/engine/tool"
)

// addTaskScope deliberately widens the current task's durable scope. Individual
// asset inserts use conservative auto scope; this tool records agent provenance.
func (t *ToolSet) addTaskScope() actool.CoreTool {
	return writeTool(
		"add_task_scope",
		"Add durable scope to the current task. Scope is the coverage denominator and authorization record. Supported kinds: company/root_domain/subdomain/ip/cidr/icp/keyword. Company accepts an existing id or name. Use entries for a batch and provide an auditable reason.",
		obj(map[string]any{
			"entries": map[string]any{"type": "array", "description": "batch entries: [{kind,value}]", "items": map[string]any{"type": "object"}},
			"kind":    str("single entry kind: company/root_domain/subdomain/ip/cidr/icp/keyword"),
			"value":   str("single entry value"),
			"reason":  str("authorization or attribution basis"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("add_task_scope not enabled: AssetStore not initialized"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("add_task_scope requires a task context"), nil
			}
			type scopeEntry struct {
				Kind  string `json:"kind"`
				Value string `json:"value"`
			}
			var input struct {
				Entries []scopeEntry `json:"entries"`
				Kind    string       `json:"kind"`
				Value   string       `json:"value"`
				Reason  string       `json:"reason"`
			}
			if err := json.Unmarshal(in, &input); err != nil {
				return actool.Errorf("invalid add_task_scope input: " + err.Error()), nil
			}
			entries := input.Entries
			if len(entries) == 0 {
				entries = []scopeEntry{{Kind: input.Kind, Value: input.Value}}
			}
			inputs := make([]db.ScopeInput, 0, len(entries))
			for _, entry := range entries {
				inputs = append(inputs, db.ScopeInput{Kind: strings.TrimSpace(entry.Kind), Value: entry.Value})
			}
			scopes, err := t.as.AddAgentScopeBatch(t.taskID, inputs, input.Reason, "agent")
			if err != nil {
				return jsonResult(map[string]any{
					"added":  []any{},
					"errors": map[string]string{"batch": err.Error()},
				})
			}
			added := make([]map[string]any, 0, len(scopes))
			for _, scope := range scopes {
				added = append(added, map[string]any{
					"kind": scope.Kind, "domain": scope.Domain, "net": scope.Net,
					"value": scope.Value, "company_id": scope.CompanyID, "source": scope.Source,
				})
			}
			return jsonResult(map[string]any{"added": added})
		},
	)
}

// listUntestedAssets exposes the untested denominator on demand.
func (t *ToolSet) listUntestedAssets() actool.CoreTool {
	return readTool(
		"list_untested_assets",
		"List in-scope assets with no confirmed non-origin fact or confirmed finding anchor. Negative facts count as tested. Filter optionally by asset type and paginate with page/page_size. Missing coverage means untested surface, not a vulnerability.",
		obj(map[string]any{
			"type":      str("optional asset type: root_domain/subdomain/service/app/endpoint/ip"),
			"page":      intp("1-based page number, default 1"),
			"page_size": intp("page size, default 10, maximum 100"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil || t.ts == nil || t.taskID <= 0 {
				return actool.Errorf("list_untested_assets requires task and asset stores"), nil
			}
			var input struct {
				Type     string `json:"type"`
				Page     int    `json:"page"`
				PageSize int    `json:"page_size"`
			}
			if err := json.Unmarshal(in, &input); err != nil {
				return actool.Errorf("invalid list_untested_assets input: " + err.Error()), nil
			}
			if input.Page <= 0 {
				input.Page = 1
			}
			if input.PageSize <= 0 {
				input.PageSize = 10
			}
			assets, total, err := t.as.ListUntestedAssets(t.taskID, t.ts.ID(), strings.TrimSpace(input.Type), input.PageSize, (input.Page-1)*input.PageSize)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"assets": assets, "total": total, "page": input.Page, "page_size": input.PageSize,
			})
		},
	)
}

// CoverageCompletionError prevents the final proof from ending a task while the
// scope still has unrecorded assets or applicable problem domains. Per-goal
// proofs that leave other goals open remain allowed. It is the central coverage
// gate shared by agent tools and server-side completion finalization.
func CoverageCompletionError(as *db.AssetStore, ts *db.ExplorationStore, taskID int64) error {
	if as == nil || ts == nil || taskID <= 0 {
		return nil
	}
	required, err := as.TaskCoverageRequired(taskID)
	if err != nil {
		return fmt.Errorf("coverage requirement check before task completion failed: %w", err)
	}
	if !required {
		return nil
	}
	coverage, err := as.TaskCoverage(taskID, ts.ID())
	if err != nil {
		return fmt.Errorf("coverage check before task completion failed: %w", err)
	}
	classCoverage, err := as.TaskClassCoverageAll(taskID, ts.ID())
	if err != nil {
		return fmt.Errorf("class coverage check before task completion failed: %w", err)
	}
	if coverage.Tested < coverage.Denominator {
		return fmt.Errorf("task completion blocked: %d of %d in-scope assets have no confirmed fact or finding; use list_untested_assets and dispatch gap intents", coverage.Denominator-coverage.Tested, coverage.Denominator)
	}
	if classCoverage.AssetsWithGaps > 0 {
		if len(classCoverage.Assets) > 0 {
			asset := classCoverage.Assets[0]
			return fmt.Errorf("task completion blocked: asset %d (%s) still has untested domains [%s]; dispatch focused coverage intents and record positive or negative conclusions", asset.AssetID, asset.Label, strings.Join(asset.Missing, ", "))
		}
		return fmt.Errorf("task completion blocked: %d assets still have untested domains", classCoverage.AssetsWithGaps)
	}
	return nil
}

// coverageCompletionError delegates to the shared exported coverage gate.
func (t *ToolSet) coverageCompletionError() error {
	return CoverageCompletionError(t.as, t.ts, t.taskID)
}

type coverageIntentMeta struct {
	AssetID        int64
	Domains        []string
	ContinuationOf int64
}

func readCoverageIntentMeta(node *db.Node) (coverageIntentMeta, bool) {
	var payload struct {
		AssetIDs []int64 `json:"asset_ids"`
		Coverage *struct {
			AssetID        int64    `json:"asset_id"`
			Domains        []string `json:"domains"`
			ContinuationOf int64    `json:"continuation_of"`
		} `json:"coverage"`
	}
	if json.Unmarshal(node.Payload, &payload) != nil || payload.Coverage == nil {
		return coverageIntentMeta{}, false
	}
	meta := coverageIntentMeta{
		AssetID:        payload.Coverage.AssetID,
		Domains:        payload.Coverage.Domains,
		ContinuationOf: payload.Coverage.ContinuationOf,
	}
	if meta.AssetID == 0 && len(payload.AssetIDs) > 0 {
		meta.AssetID = payload.AssetIDs[0]
	}
	return meta, meta.AssetID > 0 && len(meta.Domains) > 0
}

func coverageDomainPairs(missing []string) [][]string {
	pairs := make([][]string, 0, (len(missing)+1)/2)
	for start := 0; start < len(missing); start += 2 {
		end := start + 2
		if end > len(missing) {
			end = len(missing)
		}
		pairs = append(pairs, missing[start:end])
	}
	return pairs
}

func newestCoverageIntent(intents []*db.Node, assetID int64, domains []string) (*db.Node, coverageIntentMeta) {
	want := strings.Join(domains, "\x00")
	for _, node := range intents {
		meta, ok := readCoverageIntentMeta(node)
		if ok && meta.AssetID == assetID && strings.Join(meta.Domains, "\x00") == want {
			return node, meta
		}
	}
	return nil, coverageIntentMeta{}
}

func hasCoverageContinuation(intents []*db.Node, parentID int64) bool {
	for _, node := range intents {
		if meta, ok := readCoverageIntentMeta(node); ok && meta.ContinuationOf == parentID {
			return true
		}
	}
	return false
}

// EnsureCoverageIntent is the deterministic anti-stall backstop. It walks gap
// pairs in order instead of recreating a terminal duplicate. An exhausted or
// blocked original receives at most one explicitly linked continuation; done,
// stopped, and already-continued work is never blindly replayed.
func EnsureCoverageIntent(as *db.AssetStore, ts *db.ExplorationStore, taskID int64) (int64, error) {
	if as == nil || ts == nil || taskID <= 0 {
		return 0, nil
	}
	if allowed, _, err := ts.DB().CanDispatchNewWork(taskID); err != nil || !allowed {
		return 0, err
	}
	required, err := as.TaskCoverageRequired(taskID)
	if err != nil || !required {
		return 0, err
	}
	openGoal, err := ts.HasOpenGoal()
	if err != nil || !openGoal {
		return 0, err
	}
	active, err := ts.HasActiveIntent()
	if err != nil || active {
		return 0, err
	}
	classCoverage, err := as.TaskClassCoverageAll(taskID, ts.ID())
	if err != nil || len(classCoverage.Assets) == 0 {
		return 0, err
	}
	intents, err := ts.ListAllByKind(db.KindIntent)
	if err != nil {
		return 0, fmt.Errorf("list coverage intents for task %d: %w", taskID, err)
	}
	for _, asset := range classCoverage.Assets {
		for _, domains := range coverageDomainPairs(asset.Missing) {
			prior, priorMeta := newestCoverageIntent(intents, asset.AssetID, domains)
			continuationOf := int64(0)
			summary := fmt.Sprintf("Coverage gap on asset %d (%s): test %s and record a positive or explicit negative conclusion naming each domain", asset.AssetID, asset.Label, strings.Join(domains, " and "))
			if prior != nil {
				continuationEligible := prior.State == "exhausted" || prior.State == "blocked"
				if !continuationEligible || priorMeta.ContinuationOf > 0 || hasCoverageContinuation(intents, prior.ID) {
					continue
				}
				continuationOf = prior.ID
				summary = fmt.Sprintf("Continuation of coverage intent #%d after %s on asset %d (%s): resume from its recorded progress and finish %s with explicit positive or negative conclusions", prior.ID, prior.State, asset.AssetID, asset.Label, strings.Join(domains, " and "))
			}
			hits, gateErr := as.CheckAssetsIntercept(taskID, []int64{asset.AssetID})
			if gateErr != nil {
				return 0, fmt.Errorf("coverage asset scope gate failed closed for asset %d: %w", asset.AssetID, gateErr)
			}
			if len(hits) > 0 {
				// The asset became ineligible between coverage computation and
				// dispatch. Skip it rather than deadlocking every later gap.
				continue
			}
			coverage := map[string]any{"asset_id": asset.AssetID, "domains": domains}
			if continuationOf > 0 {
				coverage["continuation_of"] = continuationOf
				coverage["continuation_reason"] = prior.State
			}
			intentID, err := ts.AddIntent(map[string]any{
				"summary":   summary,
				"asset_ids": []int64{asset.AssetID},
				"coverage":  coverage,
			}, 6, []int64{asset.AssetID}, "coverage")
			if err != nil {
				return 0, fmt.Errorf("create coverage gap intent for asset %d: %w", asset.AssetID, err)
			}
			if origin, _ := ts.OriginFactID(); origin > 0 {
				_ = ts.Link(origin, db.RelDerivedFrom, intentID)
			}
			if continuationOf > 0 {
				if err := ts.Link(continuationOf, db.RelDerivedFrom, intentID); err != nil {
					return 0, fmt.Errorf("link coverage continuation %d to intent %d: %w", intentID, continuationOf, err)
				}
			}
			return intentID, nil
		}
	}
	return 0, nil
}
