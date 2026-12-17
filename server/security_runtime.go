package server

import (
	"net/http"
	"strconv"
	"strings"

	"antifox/db"
)

func (s *Server) secGetRuntimePolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	pol, err := pg.LoadRuntimePolicy()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, pol)
}

func (s *Server) secSetRuntimePolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req db.RuntimePolicy
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := db.ValidateRuntimePolicy(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.policyChangeMu.Lock()
	defer s.policyChangeMu.Unlock()
	snapshot, err := s.currentSecurityPolicySnapshot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	snapshot.Runtime = req
	gate, err := s.evaluateSecurityGate(r.Context(), "runtime-policy", snapshot)
	if err != nil {
		writeErr(w, 500, "policy was not saved because its regression gate could not run: "+err.Error())
		return
	}
	if gate.Status != "pass" {
		writeGateRejection(w, gate)
		return
	}
	if err := pg.SetRuntimePolicy(req); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.applyRuntimePolicy(); err != nil {
		writeErr(w, 500, "policy saved but live application failed closed: "+err.Error())
		return
	}
	// Enforcement can require proxy routing even when capture is off. Rebuild
	// agent options immediately so existing and future runs share the same fence.
	s.cfgMu.Lock()
	cfg, on := s.llmCfg, s.llmOn
	s.cfgMu.Unlock()
	if on {
		if err := s.applyLLM(cfg); err != nil {
			writeErr(w, 500, "policy applied but agent rebuild failed: "+err.Error())
			return
		}
	}
	writeJSON(w, 200, req)
}

func (s *Server) secListDecisions(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			writeErr(w, 400, "limit must be an integer")
			return
		}
		limit = n
	}
	decisions, err := pg.ListPolicyDecisions(db.PolicyDecisionFilter{TaskID: strings.TrimSpace(r.URL.Query().Get("task")), MinRisk: strings.TrimSpace(r.URL.Query().Get("min_risk")), Limit: limit})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"decisions": decisions})
}
