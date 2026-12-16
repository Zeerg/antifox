package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"antifox/db"
	acperm "antifox/engine/permission"
	actool "antifox/engine/tool"
	"antifox/knowledge"
)

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview.
func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		if n.State == "exhausted" || n.State == "blocked" {
			m["continuation_eligible"] = true
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if skills := normalizeSkillNames(jsonStringSlice(p["skills"])); len(skills) > 0 {
			m["skills"] = skills // planner recommendations (hints; the worker still selects)
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // upstream: which nodes this intent derives from (multiple facts can jointly produce one intent)
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // downstream: which facts/findings this intent produced
		}
		out = append(out, m)
	}
	return out
}

// jsonStringSlice converts a decoded JSON array (or a single string) to a
// string slice. It is deliberately permissive because intent payloads are
// model-authored JSON.
func jsonStringSlice(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// normalizeSkillNames trims, drops empties, and dedupes while preserving order.
// Used for planner recommendations read from add_intent input or intent payloads.
func normalizeSkillNames(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range lists {
		for _, name := range list {
			name = strings.TrimSpace(name)
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	as     *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs     *db.CompanyStore // company store (optional)
	ts     *db.ExplorationStore
	worker string
	taskID int64 // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode int64
	GoalMet   bool
	Reason    string
	writes    WriteCounts
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(intentID int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// notifyHint carries a successfully persisted batch as one rich planner event.
	// When nil, notify preserves the legacy generic wake behavior.
	notifyHint func(texts []string)
	// kb, if set, enables search_knowledge / list_knowledge_categories over the
	// two-layer knowledge base (global + this task). nil = tools report "not enabled".
	kb *knowledge.Service
	// resolveTraffic, if set, resolves a finding's reproduction steps to real recorded
	// traffic exchange ids AT RECORD TIME (so the finding's steps carry jump-to-traffic
	// links without view-time guessing). Input = the raw reproduction JSON; returns the
	// same shape with each step's exchange_id filled where it matched. nil = skip.
	resolveTraffic func(taskID int64, repro json.RawMessage) json.RawMessage
	// notifyFinding wakes the planner after the finding and reproduction are stored.
	notifyFinding func(intentID int64, summary string)
	// deliverableSnapshot is the host callback used by submit_deliverable to
	// snapshot/hash a worker's deliverable file (nil = fail safely).
	deliverableSnapshot DeliverableSnapshotFunc
}

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetHintNotifier wires rich hint deltas. It takes precedence over SetNotify for
// hint writes so a batch cannot produce both rich and generic wake-ups.
func (t *ToolSet) SetHintNotifier(fn func(texts []string)) { t.notifyHint = fn }

// SetFindingNotifier wires the mid-worker planner wake for newly stored findings.
func (t *ToolSet) SetFindingNotifier(fn func(intentID int64, summary string)) {
	t.notifyFinding = fn
}

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts    int
	Assets   int
	Findings int
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "facts:1 assets:25 findings:0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("facts:%d assets:%d findings:%d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts { return t.writes }

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	t := &ToolSet{ts: ts, worker: worker}
	if ts != nil { // auto-wire the knowledge base off the store's DB handle
		t.kb = knowledge.NewService(ts.DB())
	}
	return t
}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) { t.taskID = id }

// SetTrafficResolver wires the record-time traffic linkage callback (host-provided;
// nil = no linkage — reproduction steps are stored verbatim without exchange ids).
func (t *ToolSet) SetTrafficResolver(fn func(taskID int64, repro json.RawMessage) json.RawMessage) {
	t.resolveTraffic = fn
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). Provenance only — the asset graph is global and shared, so
// this no longer affects which assets a task can read.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// pid parses an id that may arrive as a JSON number or string ("" / 0 → 0).
func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() actool.CoreTool {
	return readTool("graph_overview",
		"(Exploration chain graph) distilled summary of the exploration situation: asset counts, sites without endpoints, frontier, findings, hints (strategic hints from the human/main agent — must be incorporated when generating intents). Call it first when planning.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			return jsonResult(t.graphOverviewData())
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData() map[string]any {
	{
		out := map[string]any{}
		// goals summary folded in so the planner needn't call list_goals each round.
		goals, _ := t.ts.ListAllByKind(db.KindGoal)
		gsum := make([]map[string]any, 0, len(goals))
		for _, g := range goals {
			var p map[string]any
			_ = json.Unmarshal(g.Payload, &p)
			gsum = append(gsum, map[string]any{"id": g.ID, "state": g.State, "text": p["text"]})
		}
		out["goals"] = gsum
		// hints: strategic hints the human/main agent attached to the graph via
		// add_hint; folded in so the planner reads them every round when generating
		// intents (otherwise they'd be written but never read).
		hints, _ := t.ts.ListByKind(db.KindHint, 50)
		hsum := make([]map[string]any, 0, len(hints))
		for _, h := range hints {
			var p map[string]any
			_ = json.Unmarshal(h.Payload, &p)
			hsum = append(hsum, map[string]any{"id": h.ID, "state": h.State, "text": p["text"]})
		}
		out["hints"] = hsum
		// lineage from the exploration edges: an intent's parents (what it
		// derived_from — possibly several facts combined) and its yields (the
		// facts/findings it produced). factFrom maps a fact → the intent that
		// produced it. This is the relationship layer the flat lists lacked.
		edges, _ := t.ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, e := range edges {
			switch e.Rel {
			case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
				parentsOf[e.To] = append(parentsOf[e.To], e.From)
			case db.RelYields: // intent --yields--> fact/finding
				yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
				factFrom[e.To] = e.From
			}
		}
		// Cold members are folded only in this presentation. Canonical list_facts,
		// node_detail, coverage queries, and prove_goal still use the real nodes.
		hidden := hiddenMembersFor(t.ts)
		fr, _ := t.ts.Frontier(100)
		out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
		all, _ := t.ts.ListAllByKind(db.KindIntent)
		var running, recentDone []*db.Node
		for _, n := range all {
			switch n.State {
			case "running":
				running = append(running, n)
			case "done", "blocked", "exhausted":
				if !hidden(n.ID) && len(recentDone) < 15 {
					recentDone = append(recentDone, n)
				}
			}
		}
		out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
		out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
		if total, err := t.ts.CountFinishedIntents(); err == nil {
			out["done_intents_total"] = total
		}
		if openCount, err := t.ts.CountByKindState(db.KindIntent, "open"); err == nil {
			out["frontier_open"] = openCount
		} else {
			out["frontier_open"] = len(fr)
		}
		if t.as != nil && t.taskID > 0 {
			if coverage, err := t.as.TaskCoverage(t.taskID, t.ts.ID()); err == nil {
				if classCoverage, classErr := t.as.TaskClassCoverage(t.taskID, t.ts.ID()); classErr == nil {
					coverage.ClassGaps = classCoverage
				}
				out["coverage"] = coverage
			}
		}
		// findings (confirmed vulns) and facts (worker exploration results) are
		// now distinct node kinds. recent_facts surfaces fact summaries (esp.
		// negative results) so the planner sees them in one call; full content
		// via node_detail(id).
		vulnCount, _ := t.ts.CountByKind(db.KindFinding)
		factCount, _ := t.ts.CountByKind(db.KindFact)
		factNodes, _ := t.ts.ListAllByKind(db.KindFact) // newest first
		out["findings"] = vulnCount                     // confirmed vulnerability count (goal judging reads this)
		out["facts"] = factCount                        // exploration fact/conclusion count (incl. negative conclusions)
		recentFacts := make([]map[string]any, 0, 20)
		for _, n := range factNodes {
			if len(recentFacts) >= 20 {
				break
			}
			if hidden(n.ID) {
				continue
			}
			m := compactNode(n)
			if from := factFrom[n.ID]; from > 0 {
				m["from_intent"] = from // which intent produced this fact
			}
			// Include confidence in the overview: lets the planner see at a glance
			// which conclusions are only inferred (especially negative conclusions —
			// don't treat them as settled); evidence is long, left to node_detail(id).
			var fp map[string]any
			if json.Unmarshal(n.Payload, &fp) == nil {
				if c, ok := fp["confidence"].(string); ok && c != "" {
					m["confidence"] = c
				}
			}
			recentFacts = append(recentFacts, m)
		}
		out["recent_facts"] = recentFacts // recent facts as {id, summary, from_intent, confidence?}; details/evidence via node_detail(id)
		// Digest bodies replace folded cold members in the bounded default view.
		// Overflow ids remain reachable through expand_digest.
		if digests, more, moreTotal := coldDigestsRecent(t.ts, 15); len(digests) > 0 {
			out["cold_digests"] = digests
			if len(more) > 0 {
				out["cold_digests_more"] = more
			}
			if moreTotal > len(more) {
				out["cold_digests_more_count"] = moreTotal
			}
		}
		// the original task (root) so the planner always has it, not just the
		// decomposed goals.
		if description, goal, err := t.ts.Root(); err == nil {
			out["task"] = map[string]any{"description": description, "goal": goal}
		}
		return out
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail).
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	return map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	return m
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return readTool("list_findings", "List [confirmed vulnerabilities] (compact: id+task_id+intent_id+vulnclass+severity+summary+status). task_id = the task the vuln belongs to, intent_id = the intent that produced it. Only vulnerabilities here — ordinary exploration facts are in list_facts. Details via node_detail(id).",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKind(db.KindFinding, 500)
			intentOf, _ := t.ts.FindingIntents() // finding id -> the intent id that produced it
			taskID := t.ts.ID()                  // exploration id = task id (all findings in this store share it)
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				m["task_id"] = taskID
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listFacts() actool.CoreTool {
	return readTool("list_facts", "List [exploration facts/conclusions] (compact: id+summary+status) — the conclusions workers produced per intent (incl. negative conclusions like 'port closed/not injectable'). Details via node_detail(id). Vulnerabilities are in list_findings.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKind(db.KindFact, 500)
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactNode(n))
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return readTool("node_detail", "Get an [exploration graph node]'s full content by id (fact/finding/intent/goal: summary + details/evidence/PoC). Exploration-graph node ids only (from list_facts / list_findings / graph_overview recent_facts). For [assets] use list_assets / asset_neighbors — asset ids are not exploration node ids; do not pass them here.",
		obj(map[string]any{"id": idp("exploration graph node id (not an asset id)")}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("id is required"), nil
			}
			n, err := t.ts.GetNode(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("exploration node %d not found. If you meant an asset, use list_assets / asset_neighbors (assets and exploration nodes are different id spaces — asset ids cannot be passed to node_detail).", id)), nil
			}
			return jsonResult(n) // full payload incl. detail / evidence
		})
}

// --- planner write tools ---

// intentItem is one exploration direction for add_intent batch/single mode.
// Skills carries optional planner recommendations (exact skill names). They are
// stored as hints in the intent payload; the worker still loads and selects
// skills itself.
type intentItem struct {
	Summary           string            `json:"summary"`
	AssetIDs          []json.RawMessage `json:"asset_ids"`
	ParentIDs         []json.RawMessage `json:"parent_ids"`
	Skills            []string          `json:"skills"`
	RecommendedSkills []string          `json:"recommended_skills"` // accepted alias
	Priority          int               `json:"priority"`
}

// skillNames returns the normalized recommendation list from either accepted
// input spelling.
func (it intentItem) skillNames() []string {
	return normalizeSkillNames(it.Skills, it.RecommendedSkills)
}

// intentPayload builds the stored intent payload, keeping planner skill
// recommendations as metadata only — no skill instructions are copied into it.
func intentPayload(it intentItem, anchors []int64) map[string]any {
	payload := map[string]any{"summary": it.Summary}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if skills := it.skillNames(); len(skills) > 0 {
		payload["skills"] = skills
	}
	return payload
}

// addOneIntent creates one intent node, links upstream lineage, returns the id.
// Constraint: intents may only anchor on confirmed knowledge — every parent_id
// must be an existing fact/finding node (cannot hang on other intents/goals/hints).
// For top-level brand-new directions leave parent_ids empty; it falls back to the
// origin fact. This enforces "every intent is anchored to a fact node, discovery-
// driven rather than invented planning" at the creation path.
func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary must not be empty")
	}
	if t.ts != nil && t.taskID > 0 {
		allowed, reason, err := t.ts.DB().CanDispatchNewWork(t.taskID)
		if err != nil {
			return 0, fmt.Errorf("dispatch gate failed closed; intent was not created: %w", err)
		}
		if !allowed {
			return 0, fmt.Errorf("new work blocked: %s", reason)
		}
	}
	// Validate anchors first (before creating the node — bad anchors would leave orphan intents).
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNode(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d does not exist: parent_ids must be ids of existing [fact/finding] nodes; leave parent_ids empty for top-level brand-new directions", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d is a %q node and cannot anchor an intent: intents may only anchor on confirmed [fact/finding] nodes — not intents/goals/hints; leave parent_ids empty for top-level brand-new directions", pidv, n.Kind)
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := pidList(it.AssetIDs)
	if len(anchors) > 0 {
		if t.as == nil {
			return 0, fmt.Errorf("asset scope gate unavailable: AssetStore is not initialized")
		}
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("asset scope gate failed closed; intent was not created: %w", err)
		}
		if len(hits) > 0 {
			reasons := make([]string, 0, len(hits))
			for _, hit := range hits {
				reasons = append(reasons, hit.Describe())
			}
			return 0, fmt.Errorf("intent rejected by authorized asset scope: %s", strings.Join(reasons, "; "))
		}
	}
	payload := intentPayload(it, anchors)
	id, err := t.ts.AddIntent(payload, priority, anchors, "planner")
	if err != nil {
		return 0, err
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	return id, nil
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return writeTool("add_intent", "Generate [exploration directions] into the frontier, linked into the exploration chain. An intent is an open exploration direction, not a fixed type — describe freely in one summary sentence what to explore/verify/exploit.\n"+
		"*Prefer batch: put all new directions filtered in a round into the intents array in one call (saves round-trips vs one call each). Returns an ids array, same length and order as intents (failed items get id=0, see errors). For a single intent, omit intents and use the top-level summary.",
		obj(map[string]any{
			"intents":    map[string]any{"type": "array", "description": "[Prefer this] array of exploration directions to add, processed in order. Each element has the same fields as the top-level fields below (summary/asset_ids/parent_ids/skills/priority). Returns an ids array equal in length and order.", "items": map[string]any{"type": "object"}},
			"summary":    str("[single] one sentence describing this exploration direction: what to do + why. A clear direction suffices; does not depend on asset ids."),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "the [target asset ids] this direction tests/attacks (**pass whenever possible**, 0/1/many; asset ids from list_assets, not exploration node ids): which assets this direction targets (sites/endpoints/params/hosts). Whenever the direction revolves around concrete assets you MUST pass them — it is the structured marker of 'which targets this exploration hits', used for coverage dedup and linking the intent into the asset chain. Leave empty only for pure global recon with genuinely no concrete target asset."},
			"parent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "upstream anchor ids (optional, 0/1/many): which existing [confirmed facts (fact)/findings (finding)] this direction was synthesized from. **Only existing fact/finding node ids allowed — not intents/goals/hints**: intents must anchor on confirmed knowledge — discovery-driven, not invented planning. Pass multiple ids when several facts jointly produce an intent; leave empty for a top-level brand-new recon direction (auto-linked to the task's origin fact)."},
			"skills":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional exact skill names from the Skill tool's available-skills listing that would help this intent's worker. These are recommendations only: the worker invokes relevant skills itself and remains responsible for selecting every applicable skill, even when this is omitted."},
			"priority":   intp("priority 0-10, default 5"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // single mode: top-level summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}

			if !batch { // single: keep the original return shape
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return readTool("list_goals", "List this task's goal nodes and their status (open/met) for judging achievement.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListAllByKind(db.KindGoal)
			return jsonResult(g)
		})
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return writeTool("prove_goal", "Call when a confirmed finding/fact proves a goal achieved: records an evidence-backed achieved conclusion for the goal (validated and auto-approved). For a negative scope conclusion use conclude_goal (requires operator approval and does not complete the goal).",
		obj(map[string]any{
			"goal_id":     idp("goal node id"),
			"evidence_id": idp("id of the finding/fact node that proves it"),
			"reason":      str("why this evidence satisfies the goal"),
		}, "goal_id", "evidence_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			return t.proveGoalResult(pid(a.GoalID), pid(a.EvidenceID), a.Reason)
		})
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return writeTool("goal_met", "[Evidence-gated final completion check] — never use this to end a planning round. It only succeeds after every task goal has an approved evidence-backed conclusion (and, in proof mode, verified deliverables); it cannot bypass per-goal proof. For a negative scope conclusion use conclude_goal, which remains proposed for operator review. Zero new intents this round is normal — just end the round.",
		obj(map[string]any{"reason": str("completion reason (must reflect the already-approved goal conclusions, not a round-ending reason)")}, "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			return t.goalMetResult(a.Reason)
		})
}

// --- worker write tools ---

func (t *ToolSet) addFinding() actool.CoreTool {
	return writeTool("report_finding", "You MUST call this tool when you find a vulnerability or prove an exposure-type risk! Records a confirmed vulnerability or a proven exposure/info-disclosure risk (unauthenticated-reachable sensitive/admin/debug interface, Swagger/config/backup exposed, sensitive-data leak, etc. — actually accessed with response evidence counts as confirmed). In task context intent_id is required (the currently executing intent id); in session context it may be omitted.",
		obj(map[string]any{
			"vulnclass": str("vulnerability class"),
			"severity":  str("critical|high|medium|low"),
			"summary":   str("finding summary"),
			"intent_id": idp("id of the intent that produced this finding (required in task context; optional in session context)"),
			"asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "affected asset ids (optional, 0/1/many): parameters/endpoints/sites etc. Fill all when one vuln affects several; may be omitted for pure observations. Defaults to the intent's target assets."},
			"domains":   map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"auth", "authz", "injection", "xss", "ssrf", "file", "logic", "exposure", "service"}}, "description": "problem domains this confirmed finding exercised; use explicit keys so coverage does not depend on prose keywords."},
			"evidence":  str("evidence/PoC text"),
			"reproduction": map[string]any{
				"type":        "object",
				"description": "[Strongly recommended] structured reproduction — for human reproduction from scratch and report delivery. Each step's request written as a [standard HTTP request message] (not a curl/command), response as [status line + key body] (don't omit key content with ...), all taken VERBATIM from the requests/responses you actually executed this run — never rewrite or fabricate; you just ran it, you know each step best.",
				"properties": map[string]any{
					"entry_point":   str("the key endpoint that triggers the vuln (method+URL), e.g. POST /user/validate/otp/forgetPasswordVerify"),
					"prerequisites": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "reproduction prerequisites: required account/role/session/prior steps. If a test account is needed, explain [how to register it] (endpoint + key request essentials) — reproducible from zero."},
					"steps": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{
						"request":  str("this step's real request, written as a [standard HTTP request message]: request line (METHOD /path?query HTTP/1.1) + key headers (Host/Content-Type/Cookie etc.) + blank line + body — verbatim from what you actually sent. [Do NOT write it as a curl/python/shell command] — even if you used curl, restore it to the equivalent HTTP message. Only when a step genuinely isn't HTTP (e.g. direct DB access, locally generated token) write the actual tool call and prefix it with [non-HTTP:]."),
						"response": str("this step's real response, written as an [HTTP response]: status line (HTTP/1.1 200 OK) + key headers + key body excerpt — verbatim from the real return. [Do NOT use ... to omit content that proves the issue]; if the response is long, keep only the fragments that locate this traffic record and prove the vuln (echo/token/error etc)."),
						"expected": str("this step's expectation/conclusion (status code + key fields, one sentence)"),
						"proves":   str("what this step proves"),
					}}, "description": "ordered reproduction steps (from entry point to proof); each step as [standard HTTP request message + key response] (not curl/commands, no ... omissions in responses) — this lets them auto-link to the recorded real traffic captures, enabling one-click jumps and screenshots"},
					"provenance": str("which exploration/intent discovered this vuln and which prior results it depends on (attack-chain provenance)"),
				},
			},
		}, "vulnclass", "severity", "summary"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				VulnClass, Severity, Summary, Evidence string
				IntentID                               json.RawMessage   `json:"intent_id"`
				AssetIDs                               []json.RawMessage `json:"asset_ids"`
				Domains                                []string          `json:"domains"`
				Reproduction                           json.RawMessage   `json:"reproduction"`
			}
			_ = json.Unmarshal(in, &a)
			payload := map[string]any{"vulnclass": a.VulnClass, "severity": a.Severity, "summary": a.Summary,
				"evidence": map[string]any{"by": t.worker, "poc": a.Evidence}}
			if len(a.Domains) > 0 {
				payload["domains"] = a.Domains
			}
			repro := a.Reproduction
			if len(repro) > 2 { // "{}" is 2 bytes; only carry a real recipe
				// Resolve steps → real traffic exchange ids at record time (host callback),
				// so the stored finding's steps carry jump-to-traffic links up front.
				if t.resolveTraffic != nil && t.taskID > 0 {
					if r := t.resolveTraffic(t.taskID, repro); len(r) > 2 {
						repro = r
					}
				}
				payload["reproduction"] = repro
			}
			var anchors []int64
			for _, raw := range a.AssetIDs {
				if p := pid(raw); p > 0 {
					anchors = append(anchors, p)
				}
			}
			intent := pid(a.IntentID)
			if len(anchors) == 0 {
				anchors = t.intentAssetIDs(intent)
			}
			if err := t.validateWriteScope(intent, anchors); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var id int64
			if t.ts != nil {
				var err error
				id, err = t.ts.AddNode(db.KindFinding, payload, 9, "confirmed", t.worker, anchors)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if intent > 0 {
					_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> finding
				}
				_, _ = t.ts.AddStandaloneFinding(t.taskID, id, a.VulnClass, a.Severity, a.Summary, a.Evidence, t.worker, anchors)
				if len(repro) > 2 { // structured reproduction recorded inline (agent fills it right after testing; requests verbatim-real)
					_ = t.ts.SetFindingReproduction(id, repro)
				}
			} else {
				// conversation context: no exploration store available, cannot record finding
				return actool.Errorf("report_finding requires a task context (exploration store not initialized)"), nil
			}
			t.writes.Findings++
			if t.notifyFinding != nil {
				t.notifyFinding(pid(a.IntentID), a.Summary)
			}
			return actool.Text(fmt.Sprintf("finding recorded: %d", id)), nil
		})
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem is one fact for record_fact batch/single mode.
type factItem struct {
	Summary    string            `json:"summary"`
	Detail     string            `json:"detail"`
	Evidence   string            `json:"evidence"`   // one line of key evidence (command + key output line) backing the conclusion for later review
	Confidence string            `json:"confidence"` // observed (seen directly) | inferred (deduced from observations)
	IntentID   json.RawMessage   `json:"intent_id"`
	AssetIDs   []json.RawMessage `json:"asset_ids"`
	Domains    []string          `json:"domains"` // explicit problem-domain keys: auth/authz/injection/xss/ssrf/file/logic/exposure/service
}

// validateWriteScope ensures a fact/finding cannot attach to a foreign intent
// or to global assets outside the current task's authorized scope.
func (t *ToolSet) validateWriteScope(intentID int64, assetIDs []int64) error {
	if t.ts == nil {
		return fmt.Errorf("exploration store is not initialized")
	}
	if intentID > 0 {
		node, err := t.ts.GetNode(intentID)
		if err != nil {
			return fmt.Errorf("load intent %d: %w", intentID, err)
		}
		if node == nil || node.Kind != db.KindIntent {
			return fmt.Errorf("intent_id %d does not belong to this task", intentID)
		}
	}
	if t.taskID > 0 && t.as != nil && len(assetIDs) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, assetIDs)
		if err != nil {
			return fmt.Errorf("asset scope check failed: %w", err)
		}
		if len(hits) > 0 {
			return fmt.Errorf("asset scope rejected: %s", hits[0].Describe())
		}
	}
	return nil
}

// intentAssetIDs returns the intent's structured target assets so facts and
// findings inherit the same anchor even when the model omits asset_ids.
func (t *ToolSet) intentAssetIDs(intentID int64) []int64 {
	if t.ts == nil || intentID <= 0 {
		return nil
	}
	n, err := t.ts.GetNode(intentID)
	if err != nil || n == nil {
		return nil
	}
	var payload struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if json.Unmarshal(n.Payload, &payload) != nil {
		return nil
	}
	return payload.AssetIDs
}

// recordOneFact writes one fact node and links it to the intent
// (intent→yields→fact). defaultIntent is the batch-mode default intent (used when
// this item omits intent_id).
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary must not be empty")
	}
	payload := map[string]any{"summary": it.Summary}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if c := strings.TrimSpace(it.Confidence); c != "" {
		payload["confidence"] = c
	}
	if len(it.Domains) > 0 {
		payload["domains"] = it.Domains
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	anchors := pidList(it.AssetIDs)
	if len(anchors) == 0 {
		anchors = t.intentAssetIDs(intent)
	}
	if err := t.validateWriteScope(intent, anchors); err != nil {
		return 0, err
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, anchors)
	if err != nil {
		return 0, err
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	t.writes.Facts++
	return id, nil
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return writeTool("record_fact", "Write an exploration [fact/conclusion] into the exploration graph, linked to the intent that produced it (intent_id). Use it to record exploration results — including [positive conclusions] like fingerprints/enumeration, and [negative conclusions] like 'port closed'/'parameter not injectable'/'no login entry found'.\n"+
		"WARNING: multiple observations from one exploration must be [combined into ONE fact], not split into many — merge whatever can be merged into one fact: summary = one summarizing sentence for this conclusion, detail = the related specifics (may contain several items). Example: a fingerprinting intent → one fact {summary:'identified site X's tech stack and response traits', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'} — NOT one fact each for status code, fingerprint, title. One intent usually produces one fact; over-splitting bloats the graph endlessly.\n"+
		"*The facts array is for writing multiple [distinct] conclusions at once (each may omit intent_id, defaulting to the top-level intent_id). Returns an ids array, same length and order as facts.\n"+
		"WARNING: write only conclusions you [actually saw] in tool output — don't imagine. evidence and confidence exist to keep inaccurate conclusions from polluting the graph:\n"+
		"  · evidence = [ONE line] of key evidence backing this conclusion (command + the output line or two that best proves it), **keep it concise** — details live in detail; don't paste big output here.\n"+
		"  · confidence = observed (seen directly in output) | inferred (deduced from observations).\n"+
		"  · **Negative conclusions** (not injectable / port closed / no entry found etc.) especially need evidence and an honest confidence — they make the planner abandon the direction and a wrong negative is costly; if you only probed once or evidence is weak, mark inferred — don't treat it as settled.",
		obj(map[string]any{
			"facts":      map[string]any{"type": "array", "description": "[use when there are multiple distinct conclusions] fact array; elements have the same fields as the top-level fields below (summary/detail/evidence/confidence/intent_id/asset_ids/domains); omitted intent_id defaults to the top-level intent_id. Returns an ids array equal in length and order.", "items": map[string]any{"type": "object"}},
			"summary":    str("[one summarizing sentence] for this exploration conclusion (a summary of detail)"),
			"intent_id":  idp("id of the intent that produced this fact (the intent you were handed; used as the per-item default in batch mode)"),
			"detail":     str("details for this fact: put all of this exploration's observations here"),
			"evidence":   str("[one line] of key evidence: command + the output line(s) that best prove the conclusion. Keep it concise — don't paste big output (details go in detail)."),
			"confidence": str("observed (seen directly in output) | inferred (deduced from observations). Negative conclusions must be labeled honestly."),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "related asset ids (optional, 0/1/many): which assets this fact concerns. Defaults to the intent's target assets when omitted."},
			"domains":    map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"auth", "authz", "injection", "xss", "ssrf", "file", "logic", "exposure", "service"}}, "description": "problem domains this conclusion actually exercised. Required for reliable coverage; use explicit keys rather than relying on prose keywords."},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // single mode + batch default intent_id
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Facts) > 0
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID) // top-level intent_id = batch default

			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.recordOneFact(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}

			if !batch { // single: keep the original return shape
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("fact recorded: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type hintItem struct {
	Text     string            `json:"text"`
	AssetIDs []json.RawMessage `json:"asset_ids"`
}

// addOneHint attaches a hint node (active/human) to the exploration graph, optionally anchored to assets, returns the id.
func (t *ToolSet) addOneHint(it hintItem) (int64, error) {
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	return t.ts.AddNode(db.KindHint, map[string]any{"text": it.Text}, 0, "active", "human", anchors)
}

func (t *ToolSet) addHint() actool.CoreTool {
	return writeTool("add_hint", "Attach a strategic hint from the human/main agent to the exploration graph — the planner reads it next time it generates intents.\n"+
		"*Prefer batch: put multiple hints into the hints array in one call (saves round-trips). Returns an ids array, same length and order as hints (failed items get id=0, see errors). For a single hint, omit hints and use the top-level text.",
		obj(map[string]any{
			"hints":     map[string]any{"type": "array", "description": "[prefer this] array of hints to add, processed in order. Each element has the same fields as the top-level fields below (text/asset_ids). Returns an ids array equal in length and order.", "items": map[string]any{"type": "object"}},
			"text":      str("[single] hint text, e.g. 'focus on post-auth endpoints'"),
			"asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "asset ids to anchor to (optional, 0/1/many)"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // single mode: top-level text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			createdTexts := make([]string, 0, len(items))
			for i, it := range items {
				id, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				createdTexts = append(createdTexts, it.Text)
			}
			if len(createdTexts) > 0 {
				if t.notifyHint != nil {
					t.notifyHint(createdTexts)
				} else if t.notify != nil {
					t.notify()
				}
			}

			if !batch { // single: keep the original return shape
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return writeTool("kill_work", "Terminate a running intent (work). Use it to stop a runaway/meaningless exploration; a terminated intent is marked stopped and will not be re-claimed automatically. Check what it's doing with get_worker_output first.",
		obj(map[string]any{"intent_id": idp("id of the intent to terminate (= work handle)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work is currently unavailable"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			if err := t.killWork(id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("sent terminate signal to the work of intent %d", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("stop doing X, focus on Y"); if the whole direction is wrong use kill_work + a new intent.
func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return writeTool("steer_work", "Inject a real-time course-correction into a running intent (work) without interrupting it or losing progress: the worker receives your instruction before its next action and adjusts. For [in-intent] corrections like 'stop doing X, focus on Y'; if the whole direction is wrong, use kill_work + a new intent instead. Check what it's doing with get_worker_output first.",
		obj(map[string]any{
			"intent_id": idp("id of the intent to steer (= work handle)"),
			"message":   str("correction instruction for the worker — be explicit about what to stop and what to switch to"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work is currently unavailable"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message is required"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("injected a steering instruction into the work of intent %d (takes effect at its next action)", id)), nil
		})
}

// getWorkerOutput returns a work's final (or up-to-termination) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return readTool("get_worker_output", "Get a work's final output conclusion by intent id. A normally-finished work returns its summary; a terminated (stopped)/failed work returns its last output up to termination (terminated=true).",
		obj(map[string]any{"intent_id": idp("intent id (= work handle)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			acts, _, err := t.ts.ActivityList(&id, 0, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var chosen, fallback *db.Activity
			for i := range acts {
				switch acts[i].Kind {
				case "result":
					chosen = &acts[i]
					fallback = &acts[i]
				case "text":
					fallback = &acts[i]
				}
			}
			pick, terminated := chosen, false
			if pick == nil {
				pick, terminated = fallback, true
			}
			if pick == nil {
				return actool.Text("(this work has no output yet)"), nil
			}
			detail, _ := t.ts.ActivityDetail(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			return jsonResult(map[string]any{
				"intent_id": id, "worker_name": pick.Worker, "final_text": detail,
				"summary": pick.Summary, "is_error": pick.IsError, "terminated": terminated,
			})
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		steps = append(steps, map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		})
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return readTool("get_worker_trace",
		"View a work's [execution process] for an intent (unlike get_worker_output which only gives the final conclusion). Three usages:\n"+
			"1) pass only intent_id → returns a summary stream of each step (summary ≤100 chars, with step_id; just an action outline, no full output);\n"+
			"2) intent_id + q → returns only the step summaries matching the keyword (searches both summaries and full output; still only summaries — use 3) for content);\n"+
			"3) intent_id + step_ids (up to 5) → returns the full content (detail) of those steps.\n"+
			"Typical flow: use 1)/2) to locate a suspicious step's step_id, then 3) to fetch its full output. Thinking steps are excluded.",
		obj(map[string]any{
			"intent_id": idp("intent id (= work handle)"),
			"q":         str("keyword: return only steps whose summary/full output matches it (optional; mutually exclusive with step_ids)"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "step_ids to fetch full content for (from 1)/2) results, at most 5 per call)"},
			"limit":     intp("return limit for the summary stream/search (optional)"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			// ③ detail drill-down by step ids (max 5), thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				var ids []int64
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 {
						ids = append(ids, v)
					}
				}
				if len(ids) > 5 {
					return actool.Errorf("step_ids is limited to 5 per call (locate them first with a call without step_ids, then fetch in batches)"), nil
				}
				acts, err := t.ts.ActivityByIDs(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					steps = append(steps, map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					})
				}
				return jsonResult(map[string]any{"intent_id": id, "steps": steps})
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearch(&id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTrace(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"intent_id": id, "steps": traceSteps(acts)})
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return readTool("search_all_worker_traces",
		"Keyword-search (q) across [the execution processes of ALL works in this task] — for recovering something a worker saw but never wrote into a fact (a path/token/error etc)."+
			"Returns only matching steps' summaries (≤100 chars), each with its intent_id; then use get_worker_trace(intent_id, step_ids=[...]) for full content. Thinking steps are excluded.",
		obj(map[string]any{
			"q":     str("keyword (searched across all work steps' summaries + full output)"),
			"limit": intp("return limit, default 100 (optional)"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q is required"), nil
			}
			acts, err := t.ts.ActivityTraceSearch(nil, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hits = append(hits, map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				})
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return readTool("list_worker_traces",
		"List the index of [works (intents) already run] in this task: intent_id + one-line direction (summary) + status."+
			"You (worker) cannot see the exploration graph — use this to find which works are worth reviewing, then get_worker_trace(intent_id) for their steps, get_worker_trace(intent_id, step_ids=[...]) for details."+
			"Only lists executed ones (running/done/exhausted/blocked/stopped), not pending open ones. Note: your task boundary is still the intent you were handed — looking at other works is only for reusing observations / avoiding duplicate work.",
		obj(map[string]any{
			"q":     str("filter by summary keyword (optional)"),
			"limit": intp("return limit, default 50 (optional)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKind(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				out = append(out, map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State})
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(), t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.addIntent(), t.proveGoal(), t.concludeGoal(), t.goalMet(),
		t.setConstraints(), t.killWorkTool(), t.steerWorkTool(),
		// report_finding: if the planner itself has confirmed a vuln during situation review, it can record it directly (same tool as worker).
		t.addFinding(),
		// Task scope and coverage tools drive focused gap planning.
		t.listAssets(), t.addTaskScope(), t.listUntestedAssets(),
		// list_companies: view company list + scope + asset counts (get company_id / understand ownership scope).
		t.listCompanies(),
		// knowledge base: search scoring rules/goals/general methodology while planning to calibrate exploration intents.
		t.searchKnowledge(), t.listKnowledgeCategories(),
	}
}
