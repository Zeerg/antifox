package server

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"time"

	"antifox/db"
)

const maxEvidenceSnapshotBytes = 16 << 20

type exchangeGetter interface {
	Get(id string) (request, response string, err error)
}

type strictExchangeSnapshotter interface {
	GetSnapshot(id string, maxBytes int64) (request, response string, err error)
}

type exchangeCaptureTimer interface {
	SnapshotCapturedAt(id string) (time.Time, error)
}

func (s *Server) snapshotExchanges() exchangeGetter {
	if s.evidenceExchanges != nil {
		return s.evidenceExchanges
	}
	return s.m.Traffic()
}

func readExchangeSnapshot(exchanges exchangeGetter, exchangeID string) (request, response string, capturedAt time.Time, err error) {
	if exchanges == nil || (reflect.ValueOf(exchanges).Kind() == reflect.Ptr && reflect.ValueOf(exchanges).IsNil()) {
		return "", "", time.Time{}, fmt.Errorf("traffic capture is unavailable")
	}
	exchangeID = strings.TrimSpace(exchangeID)
	if strict, ok := exchanges.(strictExchangeSnapshotter); ok {
		request, response, err = strict.GetSnapshot(exchangeID, maxEvidenceSnapshotBytes)
	} else {
		request, response, err = exchanges.Get(exchangeID)
	}
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("read exchange %s: %w", exchangeID, err)
	}
	if request == "" || response == "" {
		return "", "", time.Time{}, fmt.Errorf("exchange %s no longer has complete request/response captures", exchangeID)
	}
	if len(request) > maxEvidenceSnapshotBytes || len(response) > maxEvidenceSnapshotBytes {
		return "", "", time.Time{}, fmt.Errorf("exchange %s exceeds the 16 MiB snapshot limit", exchangeID)
	}
	if timed, ok := exchanges.(exchangeCaptureTimer); ok {
		capturedAt, err = timed.SnapshotCapturedAt(exchangeID)
		if err != nil {
			return "", "", time.Time{}, err
		}
	}
	return request, response, capturedAt, nil
}

func bindExchangeSnapshot(pg *db.DB, exchanges exchangeGetter, nodeID int64, exchangeID, role, notes string, sortOrder int) (*db.EvidenceBinding, error) {
	request, response, capturedAt, err := readExchangeSnapshot(exchanges, exchangeID)
	if err != nil {
		return nil, err
	}
	return pg.BindFindingEvidenceAt(nodeID, exchangeID, role, notes, sortOrder, []byte(request), []byte(response), capturedAt)
}

func evidenceBindingJSON(b *db.EvidenceBinding) map[string]any {
	out := map[string]any{
		"finding_id": b.FindingID, "node_id": b.NodeID, "version": b.Version,
		"snapshot_id": b.SnapshotID, "role": b.Role, "notes": b.Notes,
		"sort_order": b.SortOrder, "created_at": rfc3339(b.CreatedAt), "outcome": b.Outcome,
	}
	if b.Snapshot != nil {
		snapshot := map[string]any{
			"id": b.Snapshot.ID, "finding_id": b.Snapshot.FindingID, "exchange_id": b.Snapshot.ExchangeID,
			"request_sha256": b.Snapshot.RequestSHA256, "response_sha256": b.Snapshot.ResponseSHA256,
			"created_at": rfc3339(b.Snapshot.CreatedAt), "verified": true,
		}
		if db.IsTextEvidencePayload(b.Snapshot.Request) {
			snapshot["request"] = string(b.Snapshot.Request)
		} else {
			snapshot["request_base64"] = base64.StdEncoding.EncodeToString(b.Snapshot.Request)
		}
		if db.IsTextEvidencePayload(b.Snapshot.Response) {
			snapshot["response"] = string(b.Snapshot.Response)
		} else {
			snapshot["response_base64"] = base64.StdEncoding.EncodeToString(b.Snapshot.Response)
		}
		out["snapshot"] = snapshot
	}
	return out
}

// POST /api/findings/{id}/snapshots copies and binds the exchange atomically.
func (s *Server) bindFindingEvidenceSnapshot(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	nodeID, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	var req struct {
		ExchangeID string `json:"exchange_id"`
		Role       string `json:"role"`
		Notes      string `json:"notes"`
		SortOrder  int    `json:"sort_order"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	if req.Role == "" {
		req.Role = db.EvidenceRoleSupporting
	}
	binding, err := bindExchangeSnapshot(pg, s.snapshotExchanges(), nodeID, req.ExchangeID, req.Role, req.Notes, req.SortOrder)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "snapshot bind failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"binding": evidenceBindingJSON(binding), "evidence_version": binding.Version})
}

// GET /api/findings/{id}/snapshots verifies every returned request and response.
func (s *Server) listFindingEvidenceSnapshots(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	nodeID, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	bindings, err := pg.ListFindingEvidenceBindings(nodeID)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, db.ErrEvidenceTampered) {
			status = http.StatusConflict
		}
		writeErr(w, status, "evidence verification failed: "+err.Error())
		return
	}
	items := make([]map[string]any, 0, len(bindings))
	for _, binding := range bindings {
		items = append(items, evidenceBindingJSON(binding))
	}
	evidenceVersion, reportVersion, err := pg.FindingEvidenceVersions(nodeID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "read evidence versions: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "evidence_version": evidenceVersion,
		"report_evidence_version": reportVersion, "stale": reportVersion > 0 && reportVersion != evidenceVersion})
}

// POST /api/findings/{id}/retest creates an immutable verification snapshot before
// evaluating the outcome. A rejected fixed claim therefore cannot erase its input.
func (s *Server) retestFinding(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	nodeID, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	var req struct {
		ExchangeID string `json:"exchange_id"`
		Outcome    string `json:"outcome"`
		Notes      string `json:"notes"`
		SortOrder  int    `json:"sort_order"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	switch req.Outcome {
	case "reproduced", "fixed", "inconclusive":
	default:
		writeErr(w, http.StatusBadRequest, "outcome must be reproduced, fixed, or inconclusive")
		return
	}
	request, response, capturedAt, err := readExchangeSnapshot(s.snapshotExchanges(), req.ExchangeID)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "verification snapshot failed: "+err.Error())
		return
	}
	retest, binding, err := pg.RecordFindingRetestExchange(nodeID, req.ExchangeID, req.Notes, req.SortOrder, req.Outcome,
		[]byte(request), []byte(response), capturedAt)
	if err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, db.ErrEvidenceTampered) {
			status = http.StatusConflict
		}
		body := map[string]any{"error": err.Error(), "verification_snapshot_preserved": binding != nil}
		if binding != nil {
			body["binding"] = evidenceBindingJSON(binding)
		}
		writeJSON(w, status, body)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"retest": retest, "binding": evidenceBindingJSON(binding),
		"auto_triaged": retest.AutoTriaged})
}
