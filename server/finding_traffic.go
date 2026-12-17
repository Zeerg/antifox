package server

import (
	"net/http"

	"antifox/db"
	"antifox/traffic"
)

// Finding↔traffic linking API. Links live in PG; packet metadata resolves from
// the traffic store (SQLite) by id. Manual linking goes through here
// (source=manual); the task engine can later call pg.LinkFindingTraffic(...,
// "auto") to record automatically.

// POST /api/findings/{id}/traffic — body {exchange_ids:[]} links traffic to a finding.
func (s *Server) linkFindingTraffic(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	nodeID, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid finding id")
		return
	}
	var req struct {
		ExchangeIDs []string `json:"exchange_ids"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "malformed request")
		return
	}
	// Linking takes an immutable supporting snapshot first. The finding_traffic link
	// is kept for traffic navigation; reports read only the snapshot.
	versions := make([]int64, 0, len(req.ExchangeIDs))
	for _, exchangeID := range req.ExchangeIDs {
		binding, err := bindExchangeSnapshot(pg, s.snapshotExchanges(), nodeID, exchangeID, db.EvidenceRoleSupporting, "", 0)
		if err != nil {
			writeErr(w, 422, "snapshot link failed: "+err.Error())
			return
		}
		versions = append(versions, binding.Version)
	}
	if err := pg.LinkFindingTraffic(nodeID, req.ExchangeIDs, "manual"); err != nil {
		writeErr(w, 500, "link failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "linked": len(req.ExchangeIDs), "evidence_versions": versions})
}

// GET /api/findings/{id}/traffic — list traffic linked to this finding (with metadata; bodies fetched on demand).
func (s *Server) listFindingTraffic(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	nodeID, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid finding id")
		return
	}
	ids, err := pg.ListFindingTrafficIDs(nodeID)
	if err != nil {
		writeErr(w, 500, "fetch failed")
		return
	}
	var metas []traffic.ExchangeMeta
	if tr := s.m.Traffic(); tr != nil && len(ids) > 0 {
		metas, _ = tr.MetaByIDs(ids)
	}
	writeJSON(w, 200, map[string]any{"exchanges": trafficDTOs(metas)})
}

// DELETE /api/findings/{id}/traffic/{eid} — unlink.
func (s *Server) unlinkFindingTraffic(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	nodeID, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid finding id")
		return
	}
	if err := pg.UnlinkFindingTraffic(nodeID, r.PathValue("eid")); err != nil {
		writeErr(w, 500, "unlink failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
