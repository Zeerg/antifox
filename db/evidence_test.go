package db

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestComparableRequestRequiresSameCheck(t *testing.T) {
	baseline := []byte("POST /api/account?id=7 HTTP/1.1\r\nHost: target.example\r\nAuthorization: Bearer same\r\nCookie: session=alice; theme=dark\r\n\r\nname=alice")
	sameCheck := []byte("POST /api/account?id=7 HTTP/1.1\nHost: target.example\nAuthorization: Bearer same\nCookie: theme=dark; session=alice\n\nname=alice")
	if !comparableRequest(baseline, sameCheck) {
		t.Fatal("transport formatting and cookie order must not change the comparable check")
	}
	for name, candidate := range map[string]string{
		"target": "POST /api/account?id=8 HTTP/1.1\n\nname=alice",
		"method": "GET /api/account?id=7 HTTP/1.1\n\nname=alice",
		"body":   "POST /api/account?id=7 HTTP/1.1\nHost: target.example\n\nname=bob",
		"host":   "POST /api/account?id=7 HTTP/1.1\nHost: other.example\n\nname=alice",
		"auth":   "POST /api/account?id=7 HTTP/1.1\nHost: target.example\nAuthorization: Bearer other\nCookie: session=alice\n\nname=alice",
		"cookie": "POST /api/account?id=7 HTTP/1.1\nHost: target.example\nAuthorization: Bearer same\nCookie: session=mallory\n\nname=alice",
	} {
		if comparableRequest(baseline, []byte(candidate)) {
			t.Errorf("%s difference must not be comparable", name)
		}
	}
	if comparableRequest(baseline, []byte("new observation")) {
		t.Fatal("malformed request text must not be comparable")
	}
}

func TestRemediationResponseIgnoresVolatileHeaders(t *testing.T) {
	baseline := []byte("HTTP/1.1 200 OK\r\nDate: Mon, 01 Jan 2024 00:00:00 GMT\r\nSet-Cookie: session=abc\r\n\r\n{\"owner\":\"victim\"}")
	volatile := []byte("HTTP/1.1 200 OK\nDate: Tue, 02 Jan 2024 00:00:00 GMT\nSet-Cookie: session=xyz\n\n{\"owner\":\"victim\"}")
	if remediationResponseChanged(baseline, volatile) {
		t.Fatal("volatile response headers alone must not prove remediation")
	}
	fixed := []byte("HTTP/1.1 404 Not Found\nDate: Tue, 02 Jan 2024 00:00:00 GMT\n\nmissing")
	if !remediationResponseChanged(baseline, fixed) {
		t.Fatal("changed status and body must count as remediation evidence")
	}
}

func TestEvidenceSourceMaterialOrderingAndTamperDetection(t *testing.T) {
	request := []byte("GET /proof HTTP/1.1\n\n")
	response := []byte("HTTP/1.1 200 OK\n\nproof")
	second := &EvidenceBinding{Version: 2, SortOrder: 2, Role: EvidenceRoleSupporting, Snapshot: &EvidenceSnapshot{
		ID: 2, Request: request, Response: response, RequestSHA256: sha256Hex(request), ResponseSHA256: sha256Hex(response),
	}}
	first := &EvidenceBinding{Version: 1, SortOrder: 1, Role: EvidenceRoleProof, Notes: "exact proof", Snapshot: &EvidenceSnapshot{
		ID: 1, Request: request, Response: response, RequestSHA256: sha256Hex(request), ResponseSHA256: sha256Hex(response),
	}}
	material, err := EvidenceSourceMaterial([]*EvidenceBinding{second, first})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Index(material, "version 1") > strings.Index(material, "version 2") || !strings.Contains(material, "exact proof") {
		t.Fatalf("notes/order missing from source material:\n%s", material)
	}
	first.Snapshot.Request[0] = 'X'
	if _, err := EvidenceSourceMaterial([]*EvidenceBinding{first}); !errors.Is(err, ErrEvidenceTampered) {
		t.Fatalf("tampering error = %v, want ErrEvidenceTampered", err)
	}
}

func TestEvidenceVersioningTamperAndTaskRetentionPG(t *testing.T) {
	d := scratchDB(t)
	task, err := d.CreateTask("evidence", "evidence", "verify evidence", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := d.Exploration(task.ExplorationID).AddNode(KindFinding, map[string]any{
		"vulnclass": "authorization", "summary": "object access", "evidence": map[string]any{"poc": "proof"},
	}, 9, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, nodeID, "authorization", "high", "object access", "proof", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	request := []byte("GET /api/objects/7 HTTP/1.1\nHost: target.example\n\n")
	response := []byte("HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"owner\":\"victim\"}")
	baseline, err := d.BindFindingEvidence(nodeID, "exchange-original", EvidenceRoleProof, "original object response", 1, request, response)
	if err != nil {
		t.Fatal(err)
	}
	if baseline.Snapshot.RequestSHA256 != sha256Hex(request) || baseline.Snapshot.ResponseSHA256 != sha256Hex(response) {
		t.Fatal("snapshot hashes do not cover the captured bytes")
	}
	if _, err := d.GetEvidenceSnapshot(baseline.SnapshotID); err != nil {
		t.Fatalf("initial hash verification: %v", err)
	}
	if err := d.MarkFindingReportEvidenceVersion(nodeID, baseline.Version); err != nil {
		t.Fatal(err)
	}
	_, err = d.BindFindingEvidence(nodeID, "exchange-support", EvidenceRoleSupporting, "new context", 2,
		[]byte("GET /context HTTP/1.1\n\n"), []byte("HTTP/1.1 200 OK\n\ncontext"))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CheckFindingReportFresh(nodeID); !errors.Is(err, ErrStaleEvidenceReport) {
		t.Fatalf("stale check = %v, want ErrStaleEvidenceReport", err)
	}
	if err := d.MarkFindingReportEvidenceVersion(nodeID, baseline.Version); !errors.Is(err, ErrStaleEvidenceReport) {
		t.Fatalf("old report stamp = %v, want rejection", err)
	}
	if err := d.MarkFindingReportEvidenceVersion(nodeID, baseline.Version+1); err != nil {
		t.Fatalf("current report stamp: %v", err)
	}

	if _, err := d.Exec(`UPDATE evidence_snapshots SET request=$1 WHERE id=$2`, []byte("tampered"), baseline.SnapshotID); err == nil {
		t.Fatal("immutable snapshot trigger allowed an update")
	}
	// Simulate out-of-band storage corruption, then prove normal reads detect it.
	mustExec(t, d, `ALTER TABLE evidence_snapshots DISABLE TRIGGER trg_evidence_snapshots_immutable`)
	mustExec(t, d, `UPDATE evidence_snapshots SET request=$1 WHERE id=$2`, []byte("tampered"), baseline.SnapshotID)
	mustExec(t, d, `ALTER TABLE evidence_snapshots ENABLE TRIGGER trg_evidence_snapshots_immutable`)
	if _, err := d.GetEvidenceSnapshot(baseline.SnapshotID); !errors.Is(err, ErrEvidenceTampered) {
		t.Fatalf("corrupted snapshot read = %v, want ErrEvidenceTampered", err)
	}
	mustExec(t, d, `ALTER TABLE evidence_snapshots DISABLE TRIGGER trg_evidence_snapshots_immutable`)
	mustExec(t, d, `UPDATE evidence_snapshots SET request=$1 WHERE id=$2`, request, baseline.SnapshotID)
	mustExec(t, d, `ALTER TABLE evidence_snapshots ENABLE TRIGGER trg_evidence_snapshots_immutable`)

	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	retained, err := d.ListEvidenceBindingsByFindingID(findingID)
	if err != nil {
		t.Fatalf("read archived evidence: %v", err)
	}
	if len(retained) != 2 {
		t.Fatalf("archived binding count = %d, want 2", len(retained))
	}
	verified, err := d.GetEvidenceSnapshot(baseline.SnapshotID)
	if err != nil {
		t.Fatalf("snapshot did not survive task deletion: %v", err)
	}
	if string(verified.Request) != string(request) || string(verified.Response) != string(response) {
		t.Fatal("archived snapshot bytes changed")
	}
}

func TestEvidenceSourceMaterialBoundsMetadataAndBinary(t *testing.T) {
	request := []byte{0x00, 0x01, 0x02, 0x03}
	response := []byte("HTTP/1.1 200 OK\n\nok")
	binaryBinding := &EvidenceBinding{
		Version: 1, SortOrder: 1, Role: EvidenceRoleProof,
		Snapshot: &EvidenceSnapshot{
			ID: 1, Request: request, Response: response,
			RequestSHA256: sha256Hex(request), ResponseSHA256: sha256Hex(response),
		},
	}
	hugeNotes := &EvidenceBinding{
		Version: 2, SortOrder: 2, Role: EvidenceRoleProof,
		Notes: strings.Repeat("n", maxEvidenceMaterialBytes+1024),
		Snapshot: &EvidenceSnapshot{
			ID: 2, Request: request, Response: response,
			RequestSHA256: sha256Hex(request), ResponseSHA256: sha256Hex(response),
		},
	}
	material, err := EvidenceSourceMaterial([]*EvidenceBinding{binaryBinding, hugeNotes})
	if err != nil {
		t.Fatal(err)
	}
	if len(material) > maxEvidenceMaterialBytes {
		t.Fatalf("material length=%d exceeds cap %d", len(material), maxEvidenceMaterialBytes)
	}
	if strings.ContainsRune(material, '\x00') || strings.ContainsRune(material, '\x01') {
		t.Fatal("raw control bytes reached report material")
	}
	if !strings.Contains(material, "[base64]") {
		t.Fatalf("binary request was not encoded: %q", material[:min(len(material), 200)])
	}
	if !strings.Contains(material, "truncated") {
		t.Fatal("oversized material did not report truncation")
	}
}

func TestRetestRequiresFreshSingleUseVerification(t *testing.T) {
	d := scratchDB(t)
	task, err := d.CreateTask("retest freshness", "retest freshness", "verify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := d.Exploration(task.ExplorationID).AddNode(KindFinding, map[string]any{
		"vulnclass": "authorization", "summary": "object access",
	}, 9, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFinding(task.ID, nodeID, "authorization", "high", "object access", "proof", "test", nil); err != nil {
		t.Fatal(err)
	}
	request := []byte("GET /api/objects/7 HTTP/1.1\nHost: target.example\nAuthorization: Bearer same\n\n")
	baselineResponse := []byte("HTTP/1.1 200 OK\n\n{\"owner\":\"victim\"}")
	fixedResponse := []byte("HTTP/1.1 404 Not Found\n\nmissing")
	captured := time.Now().Add(-time.Hour)
	baseline, err := d.BindFindingEvidenceAt(nodeID, "baseline-exchange", EvidenceRoleProof, "", 1, request, baselineResponse, captured)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.RecordFindingRetestExchange(nodeID, "old-exchange", "", 2, "fixed", request, fixedResponse, captured.Add(-time.Minute)); !errors.Is(err, ErrVerificationNotFresh) {
		t.Fatalf("old verification error = %v, want ErrVerificationNotFresh", err)
	}
	ret, binding, err := d.RecordFindingRetestExchange(nodeID, "fresh-exchange", "", 2, "fixed", request, fixedResponse, captured.Add(time.Minute))
	if err != nil {
		t.Fatalf("fresh verification failed: %v", err)
	}
	if ret.BindingVersion != baseline.Version+1 || binding.Version != baseline.Version+1 {
		t.Fatalf("fresh verification versions retest=%d binding=%d", ret.BindingVersion, binding.Version)
	}
	if _, _, err := d.RecordFindingRetestExchange(nodeID, "fresh-exchange", "", 3, "fixed", request, fixedResponse, captured.Add(2*time.Minute)); !errors.Is(err, ErrVerificationReused) {
		t.Fatalf("reused verification error = %v, want ErrVerificationReused", err)
	}
	version, _, err := d.FindingEvidenceVersions(nodeID)
	if err != nil || version != baseline.Version+1 {
		t.Fatalf("rejected retests changed evidence version to %d: %v", version, err)
	}
}
