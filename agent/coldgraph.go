package agent

// Pure cold-graph algorithms. This file deliberately has no database or LLM
// dependency beyond the graph constants, so hot/cold analysis, debouncing, and
// component construction can be tested without external services.
//
// Edge direction matches exploration storage: From is the upstream parent and
// To is the downstream child for spawns, derived_from, and yields. Derived
// covers edges are excluded so digest views cannot alter causal reachability.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"

	"antifox/db"
)

type cgNode struct {
	ID    int64
	Kind  string
	State string
}

type cgEdge struct {
	From int64
	Rel  string
	To   int64
}

type coldParams struct {
	R int // consecutive planner rounds a node must remain cold
	K int // minimum component size to fold
}

func defaultColdParams() coldParams { return coldParams{R: 6, K: 2} }

type coldGraph struct {
	nodes    map[int64]cgNode
	children map[int64][]int64
	parents  map[int64][]int64
}

func newColdGraph(nodes []cgNode, edges []cgEdge) *coldGraph {
	g := &coldGraph{
		nodes:    make(map[int64]cgNode, len(nodes)),
		children: map[int64][]int64{},
		parents:  map[int64][]int64{},
	}
	for _, n := range nodes {
		g.nodes[n.ID] = n
	}
	for _, e := range edges {
		if e.Rel == db.RelCovers {
			continue
		}
		if _, ok := g.nodes[e.From]; !ok {
			continue
		}
		if _, ok := g.nodes[e.To]; !ok {
			continue
		}
		g.children[e.From] = append(g.children[e.From], e.To)
		g.parents[e.To] = append(g.parents[e.To], e.From)
	}
	return g
}

func isLiveIntent(n cgNode) bool {
	if n.Kind != db.KindIntent {
		return false
	}
	return n.State == "open" || n.State == "running"
}

func foldableKind(kind string) bool {
	return kind == db.KindIntent || kind == db.KindFact
}

// hotSet marks every live intent, all of its ancestors, and its direct children.
// Thus one live descendant keeps the whole upstream chain hot while unrelated
// settled leaves can cool. Iterative traversal handles deep chains and cycles.
func (g *coldGraph) hotSet() map[int64]bool {
	hot := map[int64]bool{}
	var stack []int64
	for _, n := range g.nodes {
		if isLiveIntent(n) {
			stack = append(stack, n.ID)
		}
	}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if hot[id] {
			continue
		}
		hot[id] = true
		stack = append(stack, g.parents[id]...)
	}
	for _, n := range g.nodes {
		if isLiveIntent(n) {
			for _, child := range g.children[n.ID] {
				hot[child] = true
			}
		}
	}
	return hot
}

func foldableNode(n cgNode) bool {
	if !foldableKind(n.Kind) {
		return false
	}
	if n.State == "deleted" {
		return false
	}
	if n.Kind == db.KindFact && n.State == db.StateOrigin {
		return false
	}
	return true
}

func (g *coldGraph) structuralCold(hot map[int64]bool) map[int64]bool {
	cold := map[int64]bool{}
	for id, n := range g.nodes {
		if foldableNode(n) && !hot[id] {
			cold[id] = true
		}
	}
	return cold
}

type stampOp struct {
	ID    int64
	Set   bool
	Round int64
}

// computeStampOps stamps only the first cold round and clears the stamp when a
// node becomes hot again. Existing stamps are never refreshed.
func computeStampOps(structuralCold map[int64]bool, coldSince map[int64]*int64, roundNo int64) []stampOp {
	var ops []stampOp
	seen := map[int64]bool{}
	for id := range structuralCold {
		seen[id] = true
		if coldSince[id] == nil {
			ops = append(ops, stampOp{ID: id, Set: true, Round: roundNo})
		}
	}
	for id, since := range coldSince {
		if since != nil && !seen[id] {
			ops = append(ops, stampOp{ID: id, Set: false})
		}
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].ID < ops[j].ID })
	return ops
}

func (g *coldGraph) eligibleCold(structuralCold map[int64]bool, coldSince map[int64]*int64, roundNo int64, p coldParams) map[int64]bool {
	eligible := map[int64]bool{}
	for id := range structuralCold {
		if since := coldSince[id]; since != nil && roundNo-*since >= int64(p.R) {
			eligible[id] = true
		}
	}
	return eligible
}

type block struct {
	Members []int64
	Anchors []int64 // external parents used as context, never folded
}

// group first joins cold nodes connected by real exploration edges. It then
// rescues leftover singleton siblings under a shared real parent, which handles
// a settled fan-out without merging already-formed components.
func (g *coldGraph) group(set map[int64]bool, p coldParams) []block {
	uf := newUnionFind(set)
	for from := range set {
		for _, to := range g.children[from] {
			if set[to] {
				uf.union(from, to)
			}
		}
	}

	byParent := map[int64][]int64{}
	for _, ids := range uf.components() {
		if len(ids) != 1 {
			continue
		}
		id := ids[0]
		for _, parent := range g.parents[id] {
			if g.nodes[parent].Kind != db.KindDigest {
				byParent[parent] = append(byParent[parent], id)
			}
		}
	}
	for _, siblings := range byParent {
		if len(siblings) < 2 {
			continue
		}
		for i := 1; i < len(siblings); i++ {
			uf.union(siblings[0], siblings[i])
		}
	}

	var blocks []block
	for _, ids := range uf.components() {
		if len(ids) < p.K {
			continue
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		members := make(map[int64]bool, len(ids))
		for _, id := range ids {
			members[id] = true
		}
		anchorSet := map[int64]bool{}
		for _, id := range ids {
			for _, parent := range g.parents[id] {
				if members[parent] {
					continue
				}
				if n, ok := g.nodes[parent]; ok && n.Kind != db.KindDigest {
					anchorSet[parent] = true
				}
			}
		}
		anchors := make([]int64, 0, len(anchorSet))
		for id := range anchorSet {
			anchors = append(anchors, id)
		}
		sort.Slice(anchors, func(i, j int) bool { return anchors[i] < anchors[j] })
		blocks = append(blocks, block{Members: ids, Anchors: anchors})
	}
	sort.Slice(blocks, func(i, j int) bool { return blocks[i].Members[0] < blocks[j].Members[0] })
	return blocks
}

// blockSignature invalidates a cached digest when member or anchor content
// changes. Sorting here makes the hash independent of caller ordering.
func blockSignature(b block, contentVersions map[int64]int) string {
	members := append([]int64(nil), b.Members...)
	anchors := append([]int64(nil), b.Anchors...)
	sort.Slice(members, func(i, j int) bool { return members[i] < members[j] })
	sort.Slice(anchors, func(i, j int) bool { return anchors[i] < anchors[j] })
	h := sha256.New()
	for _, id := range members {
		fmt.Fprintf(h, "m:%d:%d;", id, contentVersions[id])
	}
	for _, id := range anchors {
		fmt.Fprintf(h, "a:%d:%d;", id, contentVersions[id])
	}
	return hex.EncodeToString(h.Sum(nil))
}

type unionFind struct{ parent map[int64]int64 }

func newUnionFind(set map[int64]bool) *unionFind {
	uf := &unionFind{parent: make(map[int64]int64, len(set))}
	for id := range set {
		uf.parent[id] = id
	}
	return uf
}

func (u *unionFind) find(id int64) int64 {
	for u.parent[id] != id {
		u.parent[id] = u.parent[u.parent[id]]
		id = u.parent[id]
	}
	return id
}

func (u *unionFind) union(a, b int64) {
	ra, rb := u.find(a), u.find(b)
	if ra != rb {
		u.parent[ra] = rb
	}
}

func (u *unionFind) components() map[int64][]int64 {
	out := map[int64][]int64{}
	for id := range u.parent {
		root := u.find(id)
		out[root] = append(out[root], id)
	}
	return out
}
