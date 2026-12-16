package agent

import (
	"testing"

	"antifox/db"
)

func cgIntent(id int64, state string) cgNode {
	return cgNode{ID: id, Kind: db.KindIntent, State: state}
}
func cgFact(id int64) cgNode          { return cgNode{ID: id, Kind: db.KindFact, State: "confirmed"} }
func cgYields(from, to int64) cgEdge  { return cgEdge{From: from, Rel: db.RelYields, To: to} }
func cgDerived(from, to int64) cgEdge { return cgEdge{From: from, Rel: db.RelDerivedFrom, To: to} }
func cgRound(value int64) *int64      { return &value }

func TestColdGraphLiveBranchKeepsAncestorsHot(t *testing.T) {
	nodes := []cgNode{cgIntent(1, "done"), cgIntent(2, "done"), cgFact(3), cgIntent(4, "running")}
	edges := []cgEdge{cgDerived(1, 2), cgYields(2, 3), cgDerived(2, 4)}
	g := newColdGraph(nodes, edges)
	hot := g.hotSet()
	for _, id := range []int64{1, 2, 4} {
		if !hot[id] {
			t.Fatalf("node %d should be hot: %v", id, hot)
		}
	}
	cold := g.structuralCold(hot)
	if len(cold) != 1 || !cold[3] {
		t.Fatalf("only the settled leaf should be cold: %v", cold)
	}
}

func TestColdGraphSettledChainFormsOneComponent(t *testing.T) {
	nodes := []cgNode{cgIntent(1, "done"), cgIntent(2, "done"), cgFact(3), cgIntent(4, "done")}
	edges := []cgEdge{cgDerived(1, 2), cgYields(2, 3), cgDerived(2, 4)}
	g := newColdGraph(nodes, edges)
	cold := g.structuralCold(g.hotSet())
	stamps := map[int64]*int64{1: cgRound(1), 2: cgRound(1), 3: cgRound(1), 4: cgRound(1)}
	eligible := g.eligibleCold(cold, stamps, 100, defaultColdParams())
	blocks := g.group(eligible, defaultColdParams())
	if len(blocks) != 1 || len(blocks[0].Members) != 4 {
		t.Fatalf("expected one four-member component: %+v", blocks)
	}
}

func TestColdGraphDebounceAndRevival(t *testing.T) {
	nodes := []cgNode{cgIntent(1, "done"), cgFact(2)}
	g := newColdGraph(nodes, []cgEdge{cgYields(1, 2)})
	cold := g.structuralCold(g.hotSet())
	stamps := map[int64]*int64{1: cgRound(98), 2: cgRound(98)}
	if eligible := g.eligibleCold(cold, stamps, 100, defaultColdParams()); len(eligible) != 0 {
		t.Fatalf("nodes cooled two rounds ago must wait: %v", eligible)
	}
	if eligible := g.eligibleCold(cold, stamps, 104, defaultColdParams()); len(eligible) != 2 {
		t.Fatalf("nodes should become eligible at R rounds: %v", eligible)
	}

	ops := computeStampOps(cold, map[int64]*int64{1: cgRound(98), 2: nil, 3: cgRound(4)}, 104)
	got := map[int64]stampOp{}
	for _, op := range ops {
		got[op.ID] = op
	}
	if _, ok := got[1]; ok {
		t.Fatal("an existing cold stamp must not be refreshed")
	}
	if op := got[2]; !op.Set || op.Round != 104 {
		t.Fatalf("new cold node should be stamped: %+v", op)
	}
	if op := got[3]; op.Set {
		t.Fatalf("revived node stamp should clear: %+v", op)
	}
}

func TestColdGraphSharedParentGroupsFlatColdLeaves(t *testing.T) {
	nodes := []cgNode{cgIntent(50, "exhausted"), cgIntent(77, "running")}
	edges := []cgEdge{cgDerived(50, 77)}
	for id := int64(51); id <= 54; id++ {
		nodes = append(nodes, cgFact(id))
		edges = append(edges, cgYields(50, id))
	}
	g := newColdGraph(nodes, edges)
	cold := g.structuralCold(g.hotSet())
	stamps := map[int64]*int64{}
	for id := int64(51); id <= 54; id++ {
		stamps[id] = cgRound(1)
	}
	blocks := g.group(g.eligibleCold(cold, stamps, 100, defaultColdParams()), defaultColdParams())
	if len(blocks) != 1 || len(blocks[0].Members) != 4 {
		t.Fatalf("shared-parent leaves should form one block: %+v", blocks)
	}
	if len(blocks[0].Anchors) != 1 || blocks[0].Anchors[0] != 50 {
		t.Fatalf("hot hub should be an external anchor: %+v", blocks[0])
	}
}

func TestColdGraphSingletonAndProtectedKindsDoNotFold(t *testing.T) {
	nodes := []cgNode{
		cgIntent(1, "done"), cgFact(2),
		{ID: 3, Kind: db.KindFinding, State: "confirmed"},
		{ID: 4, Kind: db.KindGoal, State: "open"},
		{ID: 5, Kind: db.KindHint, State: "active"},
	}
	g := newColdGraph(nodes, []cgEdge{cgYields(1, 2), cgYields(1, 3)})
	cold := g.structuralCold(g.hotSet())
	if len(cold) != 2 || cold[3] || cold[4] || cold[5] {
		t.Fatalf("findings/goals/hints must remain unfolded: %v", cold)
	}
	if blocks := g.group(map[int64]bool{2: true}, defaultColdParams()); len(blocks) != 0 {
		t.Fatalf("a singleton must not fold: %+v", blocks)
	}
}

func TestColdGraphIgnoresDerivedCoversAndHandlesCycles(t *testing.T) {
	nodes := []cgNode{cgIntent(1, "done"), cgFact(2), {ID: 9, Kind: db.KindDigest, State: db.StateDigestActive}}
	edges := []cgEdge{
		cgYields(1, 2), cgDerived(2, 1),
		{From: 9, Rel: db.RelCovers, To: 1},
		{From: 9, Rel: db.RelCovers, To: 2},
	}
	g := newColdGraph(nodes, edges)
	if hot := g.hotSet(); len(hot) != 0 {
		t.Fatalf("settled cycle should be cold: %v", hot)
	}
	blocks := g.group(map[int64]bool{1: true, 2: true}, defaultColdParams())
	if len(blocks) != 1 || len(blocks[0].Members) != 2 || len(blocks[0].Anchors) != 0 {
		t.Fatalf("covers edges must not affect grouping or anchors: %+v", blocks)
	}
}

func TestColdGraphSignatureStableAndVersionSensitive(t *testing.T) {
	versions := map[int64]int{12: 0, 28: 0, 41: 0, 50: 0}
	a := block{Members: []int64{41, 12, 28}, Anchors: []int64{50}}
	b := block{Members: []int64{12, 28, 41}, Anchors: []int64{50}}
	signature := blockSignature(a, versions)
	if signature != blockSignature(b, versions) {
		t.Fatal("member ordering must not change the signature")
	}
	memberChanged := map[int64]int{12: 0, 28: 1, 41: 0, 50: 0}
	if signature == blockSignature(b, memberChanged) {
		t.Fatal("member content change must invalidate the signature")
	}
	anchorChanged := map[int64]int{12: 0, 28: 0, 41: 0, 50: 1}
	if signature == blockSignature(b, anchorChanged) {
		t.Fatal("anchor content change must invalidate the signature")
	}
}

func TestStructuralColdExcludesOriginAndDeletedNodes(t *testing.T) {
	nodes := []cgNode{
		{ID: 1, Kind: db.KindFact, State: db.StateOrigin},
		{ID: 2, Kind: db.KindFact, State: "deleted"},
		{ID: 3, Kind: db.KindFact, State: "confirmed"},
		{ID: 4, Kind: db.KindIntent, State: "deleted"},
	}
	g := newColdGraph(nodes, nil)
	cold := g.structuralCold(map[int64]bool{})
	if cold[1] || cold[2] || cold[4] {
		t.Fatalf("protected or deleted node became foldable: %v", cold)
	}
	if !cold[3] {
		t.Fatal("ordinary confirmed fact should remain foldable")
	}
}
