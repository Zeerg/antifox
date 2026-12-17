package agent

// Compactor maintains cold stamps on planner rounds and generates digest bodies
// in the background. Only the derived presentation is compacted: canonical
// facts, findings, evidence, and causal edges are never rewritten or deleted.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"antifox/db"
	"antifox/engine/llm"
	"antifox/engine/transcript"
)

type Compactor struct {
	prov   llm.Provider
	params coldParams

	minorThreshold int
	majorThreshold int
	cooldown       time.Duration
	maxDuration    time.Duration

	mu      sync.Mutex
	running map[int64]bool
	lastRun map[int64]time.Time
}

func NewCompactor(prov llm.Provider, _ string) *Compactor {
	return &Compactor{
		prov:           prov,
		params:         defaultColdParams(),
		minorThreshold: 20,
		majorThreshold: 8,
		cooldown:       60 * time.Second,
		maxDuration:    5 * time.Minute,
		running:        map[int64]bool{},
		lastRun:        map[int64]time.Time{},
	}
}

// OnPlannerRound performs only database bookkeeping synchronously. Threshold
// crossings launch a detached, bounded background job so heartbeat, resume, and
// ordinary event-driven rounds all advance the same durable cold-round state.
func (c *Compactor) OnPlannerRound(ctx context.Context, store *db.ExplorationStore) {
	if c == nil || c.prov == nil || store == nil {
		return
	}
	uncompressed, activeDigests, err := c.maintain(store)
	if err != nil {
		log.Printf("[compaction] maintain exploration %d: %v", store.ID(), err)
		return
	}
	needMinor := uncompressed >= c.minorThreshold
	needMajor := activeDigests >= c.majorThreshold
	if (!needMinor && !needMajor) || !c.tryStart(store.ID()) {
		return
	}
	go func() {
		defer c.finish(store.ID())
		bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.maxDuration)
		defer cancel()
		bg = transcript.WithSessionID(bg, fmt.Sprintf("exp%d-compactor", store.ID()))
		if needMajor {
			c.major(bg, store)
		} else {
			c.minor(bg, store)
		}
	}()
}

// maintain advances the durable round, applies first-cold/revival stamps, and
// returns trigger counts. It never calls the model.
func (c *Compactor) maintain(store *db.ExplorationStore) (uncompressed, activeDigests int, err error) {
	round, err := store.BumpRound()
	if err != nil {
		return 0, 0, err
	}
	g, _, err := loadColdGraph(store)
	if err != nil {
		return 0, 0, err
	}
	stamps, err := store.ColdStamps()
	if err != nil {
		return 0, 0, err
	}
	structuralCold := g.structuralCold(g.hotSet())
	ops := computeStampOps(structuralCold, stamps, round)
	if err := store.ApplyStampOps(toDBStampOps(ops)); err != nil {
		return 0, 0, err
	}
	applyStampsInPlace(stamps, ops)
	eligible := g.eligibleCold(structuralCold, stamps, round, c.params)
	covered, err := store.CoveredMembers()
	if err != nil {
		return 0, 0, err
	}
	for id := range eligible {
		if _, ok := covered[id]; !ok {
			uncompressed++
		}
	}
	active, err := store.ActiveDigests()
	if err != nil {
		return 0, 0, err
	}
	return uncompressed, len(active), nil
}

// minor appends digests for eligible cold components not already covered.
func (c *Compactor) minor(ctx context.Context, store *db.ExplorationStore) {
	round, err := store.RoundNo()
	if err != nil {
		log.Printf("[compaction] read round for exploration %d: %v", store.ID(), err)
		return
	}
	g, nodes, err := loadColdGraph(store)
	if err != nil {
		log.Printf("[compaction] load graph for exploration %d: %v", store.ID(), err)
		return
	}
	stamps, err := store.ColdStamps()
	if err != nil {
		log.Printf("[compaction] load stamps for exploration %d: %v", store.ID(), err)
		return
	}
	versions, err := store.ContentVersions()
	if err != nil {
		log.Printf("[compaction] load versions for exploration %d: %v", store.ID(), err)
		return
	}
	covered, err := store.CoveredMembers()
	if err != nil {
		log.Printf("[compaction] load coverage for exploration %d: %v", store.ID(), err)
		return
	}
	eligible := g.eligibleCold(g.structuralCold(g.hotSet()), stamps, round, c.params)
	uncovered := map[int64]bool{}
	for id := range eligible {
		if _, ok := covered[id]; !ok {
			uncovered[id] = true
		}
	}
	for _, b := range g.group(uncovered, c.params) {
		if ctx.Err() != nil {
			return
		}
		if err := c.foldBlock(ctx, store, g, b, nodes, versions, c.generationFor(b, nil)); err != nil {
			log.Printf("[compaction] fold exploration %d block %v: %v", store.ID(), b.Members, err)
		}
	}
	if active, err := store.ActiveDigests(); err == nil && len(active) >= c.majorThreshold {
		c.major(ctx, store)
	}
}

// major regroups all eligible source nodes. Unchanged signatures reuse their
// stored body without another model call; stale derived digests are superseded.
func (c *Compactor) major(ctx context.Context, store *db.ExplorationStore) {
	round, err := store.RoundNo()
	if err != nil {
		log.Printf("[compaction] read round for exploration %d: %v", store.ID(), err)
		return
	}
	g, nodes, err := loadColdGraph(store)
	if err != nil {
		log.Printf("[compaction] load graph for exploration %d: %v", store.ID(), err)
		return
	}
	stamps, err := store.ColdStamps()
	if err != nil {
		log.Printf("[compaction] load stamps for exploration %d: %v", store.ID(), err)
		return
	}
	versions, err := store.ContentVersions()
	if err != nil {
		log.Printf("[compaction] load versions for exploration %d: %v", store.ID(), err)
		return
	}
	active, err := store.ActiveDigests()
	if err != nil {
		log.Printf("[compaction] list digests for exploration %d: %v", store.ID(), err)
		return
	}
	eligible := g.eligibleCold(g.structuralCold(g.hotSet()), stamps, round, c.params)
	blocks := g.group(eligible, c.params)
	bySignature := map[string]*db.Node{}
	for _, digest := range active {
		signature, _ := digestSigGen(digest)
		bySignature[signature] = digest
	}
	desired := map[string]bool{}
	var create []block
	for _, b := range blocks {
		signature := blockSignature(b, versions)
		desired[signature] = true
		if _, ok := bySignature[signature]; !ok {
			create = append(create, b)
		}
	}
	var stale []int64
	for _, digest := range active {
		signature, _ := digestSigGen(digest)
		if !desired[signature] {
			stale = append(stale, digest.ID)
		}
	}
	additions := make([]db.DigestWrite, 0, len(create))
	for _, b := range create {
		if ctx.Err() != nil {
			return
		}
		payload, ok, err := c.prepareBlock(ctx, store, g, b, nodes, versions, c.generationFor(b, active))
		if err != nil {
			log.Printf("[compaction] refold exploration %d block %v: %v", store.ID(), b.Members, err)
			return
		}
		if !ok {
			// A member revived or disappeared; leave the previous active
			// digests untouched and retry from a fresh graph next round.
			return
		}
		additions = append(additions, db.DigestWrite{Payload: payload, MemberIDs: b.Members})
	}
	if err := store.ReplaceDigests(stale, additions); err != nil {
		log.Printf("[compaction] replace digests for exploration %d: %v", store.ID(), err)
	}
}

// prepareBlock generates and validates a replacement without mutating the
// graph. Major compaction prepares every block first and installs them in one
// transaction, so a provider failure cannot leave old digests superseded and
// new ones missing.
func (c *Compactor) prepareBlock(ctx context.Context, store *db.ExplorationStore, g *coldGraph, b block, nodes map[int64]*db.Node, versions map[int64]int, generation int) (map[string]any, bool, error) {
	body, err := c.compress(ctx, g, b, nodes)
	if err != nil {
		return nil, false, err
	}
	fresh, _, err := loadColdGraph(store)
	if err != nil {
		return nil, false, err
	}
	hot := fresh.hotSet()
	for _, member := range b.Members {
		if hot[member] {
			return nil, false, nil
		}
		if _, exists := fresh.nodes[member]; !exists {
			return nil, false, nil
		}
	}
	return digestPayload(body, b, nodes, generation, blockSignature(b, versions)), true, nil
}

// foldBlock is the minor-compaction path: prepare one block and publish it.
func (c *Compactor) foldBlock(ctx context.Context, store *db.ExplorationStore, g *coldGraph, b block, nodes map[int64]*db.Node, versions map[int64]int, generation int) error {
	payload, ok, err := c.prepareBlock(ctx, store, g, b, nodes, versions, generation)
	if err != nil || !ok {
		return err
	}
	_, err = store.AddDigest(payload, b.Members)
	return err
}

func (c *Compactor) generationFor(b block, active []*db.Node) int {
	members := make(map[int64]bool, len(b.Members))
	for _, id := range b.Members {
		members[id] = true
	}
	best := 0
	for _, digest := range active {
		_, generation := digestSigGen(digest)
		for _, member := range digestMemberIDs(digest) {
			if members[member] {
				if generation > best {
					best = generation
				}
				break
			}
		}
	}
	return best + 1
}

func (c *Compactor) tryStart(expID int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running[expID] {
		return false
	}
	if last, ok := c.lastRun[expID]; ok && time.Since(last) < c.cooldown {
		return false
	}
	c.running[expID] = true
	return true
}

func (c *Compactor) finish(expID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.running, expID)
	c.lastRun[expID] = time.Now()
}

func loadColdGraph(store *db.ExplorationStore) (*coldGraph, map[int64]*db.Node, error) {
	const allRows = 1 << 30
	nodes, err := store.Nodes(allRows)
	if err != nil {
		return nil, nil, fmt.Errorf("load all exploration nodes: %w", err)
	}
	edges, err := store.Edges(allRows)
	if err != nil {
		return nil, nil, fmt.Errorf("load all exploration edges: %w", err)
	}
	lightNodes := make([]cgNode, 0, len(nodes))
	byID := make(map[int64]*db.Node, len(nodes))
	for _, node := range nodes {
		lightNodes = append(lightNodes, cgNode{ID: node.ID, Kind: node.Kind, State: node.State})
		byID[node.ID] = node
	}
	lightEdges := make([]cgEdge, 0, len(edges))
	for _, edge := range edges {
		lightEdges = append(lightEdges, cgEdge{From: edge.From, Rel: edge.Rel, To: edge.To})
	}
	return newColdGraph(lightNodes, lightEdges), byID, nil
}

func toDBStampOps(ops []stampOp) []db.StampOp {
	out := make([]db.StampOp, len(ops))
	for i, op := range ops {
		out[i] = db.StampOp{ID: op.ID, Set: op.Set, Round: op.Round}
	}
	return out
}

func applyStampsInPlace(stamps map[int64]*int64, ops []stampOp) {
	for _, op := range ops {
		if op.Set {
			round := op.Round
			stamps[op.ID] = &round
		} else {
			stamps[op.ID] = nil
		}
	}
}

func digestPayload(body string, b block, nodes map[int64]*db.Node, generation int, signature string) map[string]any {
	var facts, intents []int64
	for _, id := range b.Members {
		if node := nodes[id]; node != nil && node.Kind == db.KindIntent {
			intents = append(intents, id)
		} else {
			facts = append(facts, id)
		}
	}
	return map[string]any{
		"body":       body,
		"member_ids": map[string]any{"facts": facts, "intents": intents},
		"anchor_ids": b.Anchors,
		"generation": generation,
		"signature":  signature,
	}
}

func digestSigGen(node *db.Node) (string, int) {
	var payload struct {
		Signature  string `json:"signature"`
		Generation int    `json:"generation"`
	}
	_ = json.Unmarshal(node.Payload, &payload)
	return payload.Signature, payload.Generation
}

func digestMemberIDs(node *db.Node) []int64 {
	var payload struct {
		MemberIDs struct {
			Facts   []int64 `json:"facts"`
			Intents []int64 `json:"intents"`
		} `json:"member_ids"`
	}
	_ = json.Unmarshal(node.Payload, &payload)
	ids := append([]int64(nil), payload.MemberIDs.Facts...)
	return append(ids, payload.MemberIDs.Intents...)
}

func nodeSummary(node *db.Node) string {
	if node == nil {
		return ""
	}
	var payload map[string]any
	if json.Unmarshal(node.Payload, &payload) == nil {
		if summary, ok := payload["summary"].(string); ok {
			return summary
		}
		if text, ok := payload["text"].(string); ok {
			return text
		}
	}
	return ""
}

func nodeConfidence(node *db.Node) string {
	if node == nil {
		return ""
	}
	var payload map[string]any
	if json.Unmarshal(node.Payload, &payload) == nil {
		if confidence, ok := payload["confidence"].(string); ok {
			return confidence
		}
	}
	return ""
}

func clipRunes(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit]) + "..."
}

// buildCompressionInput includes compact source summaries and causal lineage,
// never full evidence blobs. Full evidence remains available through the real
// member ids after expansion and node_detail.
func buildCompressionInput(g *coldGraph, b block, nodes map[int64]*db.Node) string {
	members := make(map[int64]bool, len(b.Members))
	for _, id := range b.Members {
		members[id] = true
	}
	var out strings.Builder
	out.WriteString("Member nodes to summarize:\n")
	for _, id := range b.Members {
		node := nodes[id]
		kind := db.KindFact
		state := ""
		if node != nil {
			kind = node.Kind
			state = node.State
		}
		fmt.Fprintf(&out, "- #%d [%s/%s] %s", id, kind, state, clipRunes(nodeSummary(node), 800))
		if confidence := nodeConfidence(node); confidence != "" {
			fmt.Fprintf(&out, " (confidence=%s)", confidence)
		}
		out.WriteByte('\n')
	}
	var edgeLines []string
	for _, from := range b.Members {
		for _, to := range g.children[from] {
			if members[to] {
				edgeLines = append(edgeLines, fmt.Sprintf("- #%d -> #%d", from, to))
			}
		}
	}
	if len(edgeLines) > 0 {
		sort.Strings(edgeLines)
		out.WriteString("\nInternal lineage edges (parent to child):\n")
		out.WriteString(strings.Join(edgeLines, "\n"))
		out.WriteByte('\n')
	}
	if len(b.Anchors) > 0 {
		out.WriteString("\nExternal parent anchors (context only; not members):\n")
		for _, id := range b.Anchors {
			node := nodes[id]
			state := ""
			if node != nil {
				state = node.State
			}
			fmt.Fprintf(&out, "- #%d [%s] %s\n", id, state, clipRunes(nodeSummary(node), 800))
		}
	}
	return out.String()
}

func (c *Compactor) compress(ctx context.Context, g *coldGraph, b block, nodes map[int64]*db.Node) (string, error) {
	response, _, _, err := c.prov.Complete(ctx, llm.CompletionRequest{
		System:    []string{compressionSystemPrompt},
		Messages:  []llm.Message{llm.UserText(buildCompressionInput(g, b, nodes))},
		MaxTokens: 1500,
		Thinking:  "disabled",
	})
	if err != nil {
		return "", fmt.Errorf("generate cold digest: %w", err)
	}
	body := strings.TrimSpace(response.Text())
	if body == "" {
		return "", fmt.Errorf("generate cold digest: model returned an empty body")
	}
	return body, nil
}

const compressionSystemPrompt = `Summarize one connected component of an authorized security exploration graph into a compact body for future planning.

Input contains real intent/fact summaries, optional confidence, lineage edges, and sometimes external parent anchors. Anchors explain context and are not members.

Requirements:
1. Synthesize what this branch established; do not merely repeat every summary.
2. Preserve distinct conclusions, especially negative results and dead ends.
3. Preserve evidence strength. Mark observed versus inferred conclusions. An inferred negative or uncertain result must not become definitive.
4. Attach source node ids to every conclusion, for example (#12,#28), so the original nodes can be restored.
5. Preserve causal lineage where it matters. Do not invent facts, findings, evidence, or relationships.
6. Be substantially shorter than the combined input while retaining decision-relevant detail.

Output only the digest body.`
