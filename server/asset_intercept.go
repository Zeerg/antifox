package server

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

type assetInterceptRuleReq struct {
	Enabled   bool       `json:"enabled"`
	Action    string     `json:"action"`
	Kind      string     `json:"kind"`
	Pattern   string     `json:"pattern"`
	Note      string     `json:"note"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func validateAssetInterceptRuleReq(req *assetInterceptRuleReq, task bool) error {
	req.Pattern = strings.TrimSpace(req.Pattern)
	if req.Pattern == "" {
		return fmt.Errorf("pattern must not be empty")
	}
	switch req.Kind {
	case "exact_domain", "exact_url", "fuzzy_domain", "fuzzy_ip", "fuzzy_url":
	case "exact_ip":
		if net.ParseIP(req.Pattern) == nil {
			return fmt.Errorf("exact_ip requires a valid IP address")
		}
	case "cidr":
		if _, _, err := net.ParseCIDR(req.Pattern); err != nil {
			return fmt.Errorf("cidr requires a valid network: %w", err)
		}
	default:
		return fmt.Errorf("unknown asset rule kind %q", req.Kind)
	}
	if task {
		if req.Action == "" {
			req.Action = "block"
		}
		if req.Action != "allow" && req.Action != "block" {
			return fmt.Errorf("action must be allow or block")
		}
	}
	return nil
}

func (s *Server) assetInterceptListRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rules, err := pg.ListAssetInterceptRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *Server) assetInterceptCreateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req assetInterceptRuleReq
	if decode(r, &req) != nil {
		writeErr(w, 400, "invalid asset rule JSON")
		return
	}
	if err := validateAssetInterceptRuleReq(&req, false); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.CreateAssetInterceptRule(req.Kind, req.Pattern, req.Note, req.Enabled, req.ExpiresAt)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rule)
}

func (s *Server) assetInterceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req assetInterceptRuleReq
	if decode(r, &req) != nil {
		writeErr(w, 400, "invalid asset rule JSON")
		return
	}
	if err := validateAssetInterceptRuleReq(&req, false); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.UpdateAssetInterceptRule(id, req.Kind, req.Pattern, req.Note, req.Enabled, req.ExpiresAt)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rule)
}

func (s *Server) assetInterceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	if err := pg.DeleteAssetInterceptRule(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) taskInterceptListRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	rules, err := pg.Assets().ListTaskInterceptRules(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *Server) taskInterceptCreateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	var req assetInterceptRuleReq
	if decode(r, &req) != nil {
		writeErr(w, 400, "invalid task asset rule JSON")
		return
	}
	if err := validateAssetInterceptRuleReq(&req, true); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.Assets().CreateTaskInterceptRule(taskID, req.Action, req.Kind, req.Pattern, req.Note, req.Enabled, req.ExpiresAt)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rule)
}

func (s *Server) taskInterceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, taskOK := pathInt(r, "id")
	ruleID, ruleOK := pathInt(r, "rid")
	if !taskOK || !ruleOK || taskID <= 0 || ruleID <= 0 {
		writeErr(w, 400, "bad task or rule id")
		return
	}
	var req assetInterceptRuleReq
	if decode(r, &req) != nil {
		writeErr(w, 400, "invalid task asset rule JSON")
		return
	}
	if err := validateAssetInterceptRuleReq(&req, true); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.Assets().UpdateTaskInterceptRule(taskID, ruleID, req.Action, req.Kind, req.Pattern, req.Note, req.Enabled, req.ExpiresAt)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rule)
}

func (s *Server) taskInterceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, taskOK := pathInt(r, "id")
	ruleID, ruleOK := pathInt(r, "rid")
	if !taskOK || !ruleOK {
		writeErr(w, 400, "bad task or rule id")
		return
	}
	deleted, err := pg.Assets().DeleteTaskInterceptRule(taskID, ruleID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": deleted})
}
