package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"testing"

	"antifox/db"
	"antifox/traffic"
)

type fakeExchangeGetter struct {
	exchanges map[string][2]string
}

func (f *fakeExchangeGetter) Get(id string) (string, string, error) {
	exchange, ok := f.exchanges[id]
	if !ok {
		return "", "", fmt.Errorf("exchange %s deleted", id)
	}
	return exchange[0], exchange[1], nil
}

func TestBindEvidenceSnapshotRejectsUnavailableTraffic(t *testing.T) {
	var capture *traffic.Traffic
	if _, err := bindExchangeSnapshot(nil, capture, 1, "exchange", db.EvidenceRoleProof, "", 0); err == nil {
		t.Fatal("typed-nil traffic capture must return an error, not panic")
	}
}

func TestEvidenceSnapshotRetestAndStaleReportServerPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("evidence server", "evidence server", "verify server evidence", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskRecordID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{
		"vulnclass": "authorization", "severity": "high", "summary": "object access",
		"evidence": map[string]any{"poc": "original proof"},
	}, 9, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := m.pg.AddFinding(taskRecordID, nodeID, "authorization", "high", "object access", "original proof", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	const originalRequest = "GET /api/objects/7 HTTP/1.1\nHost: target.example\n\n"
	const changedHeaderRequest = "GET /api/objects/7 HTTP/1.1\nHost: target.example\nX-Retest: true\n\n"
	exchanges := &fakeExchangeGetter{exchanges: map[string][2]string{
		"original":     {originalRequest, "HTTP/1.1 200 OK\n\n{\"owner\":\"victim\"}"},
		"unrelated":    {"GET /api/other HTTP/1.1\n\n", "HTTP/1.1 200 OK\n\nok"},
		"fixed":        {changedHeaderRequest, "HTTP/1.1 404 Not Found\n\nmissing"},
		"reproduced":   {changedHeaderRequest, "HTTP/1.1 200 OK\n\n{\"owner\":\"victim\"}"},
		"inconclusive": {changedHeaderRequest, "HTTP/1.1 500 Internal Server Error\n\nunknown"},
	}}
	s := New(context.Background(), m, t.TempDir(), t.TempDir())
	s.evidenceExchanges = exchanges
	emptyReportID, err := m.pg.AddReportWithEvidence(taskRecordID, "evidence", "empty.md", "/unused/empty.md", 10, "", map[int64]int64{nodeID: 0})
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := bindExchangeSnapshot(m.pg, exchanges, nodeID, "original", db.EvidenceRoleProof, "original response", 1)
	if err != nil {
		t.Fatal(err)
	}
	delete(exchanges.exchanges, "original")
	verified, err := m.pg.GetEvidenceSnapshot(baseline.SnapshotID)
	if err != nil || string(verified.Request) != originalRequest {
		t.Fatalf("snapshot did not survive traffic deletion: snapshot=%+v err=%v", verified, err)
	}
	emptyDownloadReq := httptest.NewRequest("GET", "/api/reports/report/download", nil)
	emptyDownloadReq.SetPathValue("id", strconv.FormatInt(emptyReportID, 10))
	emptyDownloadRec := httptest.NewRecorder()
	s.downloadReportByID(emptyDownloadRec, emptyDownloadReq)
	if emptyDownloadRec.Code != 409 {
		t.Fatalf("first evidence did not stale an evidence-free report: %d", emptyDownloadRec.Code)
	}
	if err := m.pg.MarkFindingReportEvidenceVersion(nodeID, baseline.Version); err != nil {
		t.Fatal(err)
	}
	reportID, err := m.pg.AddReportWithEvidence(taskRecordID, "evidence", "stale.md", "/unused/stale.md", 10, "", map[int64]int64{nodeID: baseline.Version})
	if err != nil {
		t.Fatal(err)
	}

	// A 200 from a different endpoint is not a comparable remediation check.
	req := httptest.NewRequest("POST", "/api/findings/node/retest", bytes.NewBufferString(`{"exchange_id":"unrelated","outcome":"fixed"}`))
	req.SetPathValue("id", strconv.FormatInt(nodeID, 10))
	rec := httptest.NewRecorder()
	s.retestFinding(rec, req)
	if rec.Code != 422 {
		t.Fatalf("non-comparable fixed response = %d, body=%s", rec.Code, rec.Body.String())
	}
	var rejected struct {
		Binding struct {
			SnapshotID int64 `json:"snapshot_id"`
		} `json:"binding"`
		Preserved bool `json:"verification_snapshot_preserved"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rejected); err != nil {
		t.Fatal(err)
	}
	if !rejected.Preserved || rejected.Binding.SnapshotID == 0 {
		t.Fatalf("rejected verification snapshot was not preserved: %+v", rejected)
	}
	if _, err := m.pg.GetEvidenceSnapshot(rejected.Binding.SnapshotID); err != nil {
		t.Fatalf("rejected verification hash verification: %v", err)
	}
	if enrichment, _ := m.pg.GetFindingEnrichment(nodeID); enrichment != nil && enrichment.Status == "fixed" {
		t.Fatal("non-comparable evidence auto-triaged the finding as fixed")
	}

	// A rejected retest preserves its audit snapshot but must not advance the
	// active evidence version or stale a report that is still current.
	if _, err := s.buildReportInputChecked(task, nil); err != nil {
		t.Fatalf("rejected retest made report input fail: %v", err)
	}
	if version, _, err := m.pg.FindingEvidenceVersions(nodeID); err != nil || version != baseline.Version {
		t.Fatalf("rejected retest advanced evidence version to %d (want %d), err=%v", version, baseline.Version, err)
	}

	// The same method, target and body qualifies even when transport headers differ.
	fixedReq := httptest.NewRequest("POST", "/api/findings/node/retest", bytes.NewBufferString(`{"exchange_id":"fixed","outcome":"fixed"}`))
	fixedReq.SetPathValue("id", strconv.FormatInt(nodeID, 10))
	fixedRec := httptest.NewRecorder()
	s.retestFinding(fixedRec, fixedReq)
	if fixedRec.Code != 201 {
		t.Fatalf("comparable fixed response = %d, body=%s", fixedRec.Code, fixedRec.Body.String())
	}
	enrichment, err := m.pg.GetFindingEnrichment(nodeID)
	if err != nil || enrichment == nil || enrichment.Status != "fixed" {
		t.Fatalf("comparable retest did not auto-triage fixed: enrichment=%+v err=%v", enrichment, err)
	}

	for _, outcome := range []string{"reproduced", "inconclusive"} {
		if err := m.pg.UpdateFindingEnrichmentFields(nodeID, "", "", "", "confirmed"); err != nil {
			t.Fatal(err)
		}
		body := bytes.NewBufferString(`{"exchange_id":"` + outcome + `","outcome":"` + outcome + `"}`)
		outcomeReq := httptest.NewRequest("POST", "/api/findings/node/retest", body)
		outcomeReq.SetPathValue("id", strconv.FormatInt(nodeID, 10))
		outcomeRec := httptest.NewRecorder()
		s.retestFinding(outcomeRec, outcomeReq)
		if outcomeRec.Code != 201 {
			t.Fatalf("%s response = %d, body=%s", outcome, outcomeRec.Code, outcomeRec.Body.String())
		}
		enrichment, err = m.pg.GetFindingEnrichment(nodeID)
		if err != nil || enrichment == nil || enrichment.Status != "confirmed" {
			t.Fatalf("%s unexpectedly changed triage: enrichment=%+v err=%v", outcome, enrichment, err)
		}
	}

	// The accepted verification advanced evidence past the old report.
	downloadReq := httptest.NewRequest("GET", "/api/reports/report/download", nil)
	downloadReq.SetPathValue("id", strconv.FormatInt(reportID, 10))
	downloadRec := httptest.NewRecorder()
	s.downloadReportByID(downloadRec, downloadReq)
	if downloadRec.Code != 409 {
		t.Fatalf("stale report download = %d, want 409; body=%s", downloadRec.Code, downloadRec.Body.String())
	}

	if err := m.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	archived, err := m.pg.ListEvidenceBindingsByFindingID(findingID)
	if err != nil || len(archived) != 4 {
		t.Fatalf("task deletion lost accepted evidence: bindings=%d err=%v", len(archived), err)
	}
	if _, err := m.pg.GetEvidenceSnapshot(baseline.SnapshotID); err != nil {
		t.Fatalf("task deletion invalidated original hashes: %v", err)
	}
}

func TestReportRegenerationUsesCurrentEvidenceAndFreshEnrichment(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("report regeneration", "report regeneration", "verify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	nodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{
		"vulnclass": "authorization", "severity": "high", "summary": "object access",
	}, 9, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.AddFinding(taskID, nodeID, "authorization", "high", "object access", "proof", "test", nil); err != nil {
		t.Fatal(err)
	}
	exchanges := &fakeExchangeGetter{exchanges: map[string][2]string{
		"baseline": {"GET /api/objects/7 HTTP/1.1\nHost: target.example\n\n", "HTTP/1.1 200 OK\n\nvulnerable"},
		"support":  {"GET /api/objects/7 HTTP/1.1\nHost: target.example\n\n", "HTTP/1.1 200 OK\n\nmore proof"},
	}}
	s := New(context.Background(), m, t.TempDir(), t.TempDir())
	s.evidenceExchanges = exchanges
	baseline, err := bindExchangeSnapshot(m.pg, exchanges, nodeID, "baseline", db.EvidenceRoleProof, "", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.MarkFindingReportEvidenceVersion(nodeID, baseline.Version); err != nil {
		t.Fatal(err)
	}
	enrichment := &db.FindingEnrichment{
		NodeID: nodeID, Name: "AI narrative", Source: "ai",
		Description: json.RawMessage(`[{"type":"text","text":"current narrative"}]`),
	}
	if err := m.pg.UpsertFindingEnrichmentAtEvidenceVersion(enrichment, baseline.Version); err != nil {
		t.Fatal(err)
	}
	in, err := s.buildReportInputChecked(task, nil)
	if err != nil || len(in.Findings) != 1 || in.Findings[0].Enrichment == nil {
		t.Fatalf("current enrichment not reused: in=%+v err=%v", in, err)
	}
	if _, err := bindExchangeSnapshot(m.pg, exchanges, nodeID, "support", db.EvidenceRoleSupporting, "", 2); err != nil {
		t.Fatal(err)
	}
	in, err = s.buildReportInputChecked(task, nil)
	if err != nil {
		t.Fatalf("new evidence must allow report regeneration: %v", err)
	}
	if len(in.Findings) != 1 || in.Findings[0].EvidenceVersion != baseline.Version+1 {
		t.Fatalf("regenerated report did not consume current evidence: %+v", in.Findings)
	}
	if in.Findings[0].Enrichment != nil {
		t.Fatal("stale enrichment was reused for the new evidence version")
	}
}

func TestEvidenceBindingJSONBinaryPayloadRoundTrip(t *testing.T) {
	request := []byte{0x00, 0x01, 0x02, 0x03}
	response := []byte{0xff, 0xfe, 0xfd}
	binding := &db.EvidenceBinding{
		FindingID: 1, NodeID: 2, Version: 1, SnapshotID: 3, Role: db.EvidenceRoleProof,
		Snapshot: &db.EvidenceSnapshot{
			ID: 3, FindingID: 1, ExchangeID: "binary",
			Request: request, Response: response,
			RequestSHA256:  fmt.Sprintf("%x", sha256.Sum256(request)),
			ResponseSHA256: fmt.Sprintf("%x", sha256.Sum256(response)),
		},
	}
	out := evidenceBindingJSON(binding)
	snapshot := out["snapshot"].(map[string]any)
	if _, ok := snapshot["request"]; ok {
		t.Fatal("control-byte request was emitted as text")
	}
	encoded, _ := snapshot["request_base64"].(string)
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || !bytes.Equal(decoded, request) {
		t.Fatalf("request base64 did not round-trip: %q err=%v", encoded, err)
	}
	encoded, _ = snapshot["response_base64"].(string)
	decoded, err = base64.StdEncoding.DecodeString(encoded)
	if err != nil || !bytes.Equal(decoded, response) {
		t.Fatalf("response base64 did not round-trip: %q err=%v", encoded, err)
	}
}
