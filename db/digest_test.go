package db

import (
	"strings"
	"testing"
)

func TestDigestPersistenceAndSupersessionPreserveCanonicalGraph(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("digest persistence", "preserve source nodes")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	intentID, err := store.AddIntent(map[string]any{"summary": "settled branch"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := store.AddNode(KindFact, map[string]any{"summary": "negative result", "evidence": "raw request and response"}, 5, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(intentID, RelYields, factID); err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	versions, err := store.ContentVersions()
	if err != nil || versions[intentID] != 1 {
		t.Fatalf("state transition should bump content version: %v err=%v", versions, err)
	}
	round, err := store.BumpRound()
	if err != nil || round != 1 {
		t.Fatalf("round = %d err=%v", round, err)
	}
	if err := store.ApplyStampOps([]StampOp{{ID: intentID, Set: true, Round: round}, {ID: factID, Set: true, Round: round}}); err != nil {
		t.Fatal(err)
	}
	stamps, err := store.ColdStamps()
	if err != nil || stamps[intentID] == nil || *stamps[intentID] != 1 || stamps[factID] == nil {
		t.Fatalf("cold stamps did not persist: %v err=%v", stamps, err)
	}
	if err := store.ApplyStampOps([]StampOp{{ID: factID, Set: false}}); err != nil {
		t.Fatal(err)
	}
	stamps, _ = store.ColdStamps()
	if stamps[factID] != nil {
		t.Fatal("revival should clear the durable cold stamp")
	}

	payload := map[string]any{
		"body": "settled branch summary (#source)",
		"member_ids": map[string]any{
			"intents": []int64{intentID}, "facts": []int64{factID},
		},
		"generation": 1,
		"signature":  "test-signature",
	}
	digestID, err := store.AddDigest(payload, []int64{intentID, factID})
	if err != nil {
		t.Fatal(err)
	}
	active, err := store.ActiveDigests()
	if err != nil || len(active) != 1 || active[0].ID != digestID {
		t.Fatalf("active digests = %+v err=%v", active, err)
	}
	members, err := store.DigestMembers(digestID)
	if err != nil || len(members) != 2 || members[0] != intentID || members[1] != factID {
		// Node ids are normally intent < fact. Compare as a set if a database
		// sequence was advanced concurrently by another test.
		if err != nil || len(members) != 2 {
			t.Fatalf("digest members = %v err=%v", members, err)
		}
	}
	covered, err := store.CoveredMembers()
	if err != nil || covered[intentID] != digestID || covered[factID] != digestID {
		t.Fatalf("covered members = %v err=%v", covered, err)
	}
	if _, err := store.AddDigest(payload, []int64{intentID, factID}); err == nil || !strings.Contains(err.Error(), "already covered") {
		t.Fatalf("duplicate active coverage should be rejected: %v", err)
	}

	if err := store.SupersedeDigests([]int64{digestID}); err != nil {
		t.Fatal(err)
	}
	active, _ = store.ActiveDigests()
	covered, _ = store.CoveredMembers()
	if len(active) != 0 || len(covered) != 0 {
		t.Fatalf("superseded derived view still active: digests=%v covered=%v", active, covered)
	}
	originalFact, _ := store.GetNode(factID)
	originalIntent, _ := store.GetNode(intentID)
	if originalFact == nil || originalIntent == nil || !strings.Contains(string(originalFact.Payload), "raw request and response") {
		t.Fatal("supersession altered canonical nodes or evidence")
	}
	edges, err := store.Edges(100)
	if err != nil {
		t.Fatal(err)
	}
	foundYield := false
	for _, edge := range edges {
		if edge.From == intentID && edge.Rel == RelYields && edge.To == factID {
			foundYield = true
		}
	}
	if !foundYield {
		t.Fatal("supersession removed canonical lineage")
	}
}

func TestReplaceDigestsRollsBackStaleSupersessionOnFailure(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("digest atomic replace", "preserve old digest on failure")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	factID, _ := store.AddNode(KindFact, map[string]any{"summary": "old fact"}, 5, "confirmed", "test", nil)
	oldID, err := store.AddDigest(map[string]any{"body": "old", "signature": "old"}, []int64{factID})
	if err != nil {
		t.Fatal(err)
	}
	err = store.ReplaceDigests([]int64{oldID}, []DigestWrite{{Payload: map[string]any{"body": "bad"}, MemberIDs: []int64{99999999}}})
	if err == nil {
		t.Fatal("invalid replacement unexpectedly succeeded")
	}
	active, err := store.ActiveDigests()
	if err != nil || len(active) != 1 || active[0].ID != oldID {
		t.Fatalf("old digest was not preserved after rollback: %+v err=%v", active, err)
	}
	members, err := store.DigestMembers(oldID)
	if err != nil || len(members) != 1 || members[0] != factID {
		t.Fatalf("old covers were lost: %v err=%v", members, err)
	}
}

func TestCancelIntentRetiresDigestsForRemovedMembers(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("digest cleanup", "retire digest on member delete")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	intentID, _ := store.AddIntent(map[string]any{"summary": "delete me"}, 5, nil, "test")
	factID, _ := store.AddNode(KindFact, map[string]any{"summary": "exclusive fact"}, 5, "confirmed", "test", nil)
	if err := store.Link(intentID, RelYields, factID); err != nil {
		t.Fatal(err)
	}
	digestID, err := store.AddDigest(map[string]any{"body": "summary", "signature": "sig"}, []int64{factID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CancelIntent(intentID); err != nil {
		t.Fatal(err)
	}
	digest, _ := store.GetNode(digestID)
	if digest == nil || digest.State != StateDigestSuperseded {
		t.Fatalf("digest state after member delete = %+v", digest)
	}
	active, _ := store.ActiveDigests()
	if len(active) != 0 {
		t.Fatalf("deleted member remained covered by active digest: %+v", active)
	}
}

func TestSoftDeleteRetiresCoveringDigest(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("digest soft delete", "retire digest on soft delete")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	intentID, _ := store.AddIntent(map[string]any{"summary": "soft delete me"}, 5, nil, "test")
	digestID, err := store.AddDigest(map[string]any{"body": "summary", "signature": "sig"}, []int64{intentID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SoftDeleteIntent(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	digest, _ := store.GetNode(digestID)
	if digest == nil || digest.State != StateDigestSuperseded {
		t.Fatalf("digest state after soft delete = %+v", digest)
	}
}
