package db

import (
	"strings"
	"testing"
)

func TestListDeliverablesTaskOrdered(t *testing.T) {
	d := scratchDB(t)
	task, es := createConclusionTestTask(t, d, "list deliverables")
	other, otherES := createConclusionTestTask(t, d, "list other deliverables")
	intentID, err := es.AddIntent(map[string]any{"summary": "produce files"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	otherIntent, err := otherES.AddIntent(map[string]any{"summary": "other files"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	empty, err := d.ListDeliverables(task.ID)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty list = %#v err=%v", empty, err)
	}
	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)
	first, err := d.DeclareDeliverable(task.ID, intentID, "a.txt", "worker", 1, shaA)
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.DeclareDeliverable(task.ID, intentID, "dir/b.txt", "worker-2", 2, shaB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeclareDeliverable(other.ID, otherIntent, "other.txt", "worker", 3, shaA); err != nil {
		t.Fatal(err)
	}
	if _, err := d.VerifyDeliverable(task.ID, second.ID, "operator", shaB); err != nil {
		t.Fatal(err)
	}
	got, err := d.ListDeliverables(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != first.ID || got[1].ID != second.ID {
		t.Fatalf("list order/ids = %+v, want [%d %d]", got, first.ID, second.ID)
	}
	if got[0].SourcePath != "a.txt" || got[0].VerificationStatus != DeliverableUnverified {
		t.Fatalf("first deliverable = %+v", got[0])
	}
	if got[1].SourcePath != "dir/b.txt" || got[1].VerificationStatus != DeliverableVerified || got[1].VerifiedSHA256 != shaB {
		t.Fatalf("second deliverable = %+v", got[1])
	}
	if _, err := d.ListDeliverables(0); err == nil {
		t.Fatal("ListDeliverables(0) should error")
	}
}
