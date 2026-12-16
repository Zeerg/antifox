package db

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

func AssetInterceptKindLabel(kind string) string {
	switch kind {
	case "exact_domain":
		return "exact domain"
	case "exact_ip":
		return "exact IP"
	case "exact_url":
		return "exact URL"
	case "fuzzy_domain":
		return "domain substring"
	case "fuzzy_ip":
		return "IP substring"
	case "fuzzy_url":
		return "URL substring"
	case "cidr":
		return "CIDR"
	}
	return kind
}

func (r AssetInterceptRule) Reason() string {
	s := fmt.Sprintf("matched asset scope rule [%s: %s]", AssetInterceptKindLabel(r.Kind), r.Pattern)
	if note := strings.TrimSpace(r.Note); note != "" {
		s += " (" + note + ")"
	}
	return s
}

func (r AssetInterceptRule) ActiveAt(now time.Time) bool {
	return r.Enabled && (r.ExpiresAt == nil || r.ExpiresAt.After(now))
}

func matchOne(r AssetInterceptRule, domains, ips, urls []string) (string, bool) {
	p := strings.TrimSpace(r.Pattern)
	if p == "" {
		return "", false
	}
	switch r.Kind {
	case "exact_domain":
		for _, d := range domains {
			if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(d), "."), strings.TrimSuffix(p, ".")) {
				return d, true
			}
		}
	case "exact_ip":
		for _, raw := range ips {
			if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil && ip.Equal(net.ParseIP(p)) {
				return raw, true
			}
		}
	case "exact_url":
		for _, u := range urls {
			if strings.TrimSpace(u) == p {
				return u, true
			}
		}
	case "fuzzy_domain":
		for _, d := range domains {
			if d != "" && strings.Contains(strings.ToLower(d), strings.ToLower(p)) {
				return d, true
			}
		}
	case "fuzzy_ip":
		for _, ip := range ips {
			if ip != "" && strings.Contains(ip, p) {
				return ip, true
			}
		}
	case "fuzzy_url":
		for _, u := range urls {
			if u != "" && strings.Contains(strings.ToLower(u), strings.ToLower(p)) {
				return u, true
			}
		}
	case "cidr":
		_, ipnet, err := net.ParseCIDR(p)
		if err != nil {
			return "", false
		}
		for _, raw := range ips {
			if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil && ipnet.Contains(ip) {
				return raw, true
			}
		}
	}
	return "", false
}

func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	now := time.Now()
	for _, r := range rules {
		if !r.ActiveAt(now) {
			continue
		}
		if v, ok := matchOne(r, domains, ips, urls); ok {
			return r, v, true
		}
	}
	return AssetInterceptRule{}, "", false
}

func (a *Asset) interceptCandidates() (domains, ips, urls []string) {
	add := func(dst *[]string, value string) {
		if value = strings.TrimSpace(value); value != "" {
			*dst = append(*dst, value)
		}
	}
	add(&domains, a.Domain)
	// Root domain is a derived organizational attribute, not a separate
	// target the agent can test. Requiring it independently would reject an
	// exact subdomain allow rule.
	for _, d := range a.BoundDomains {
		add(&domains, d)
	}
	add(&ips, a.IP)
	add(&urls, a.URL)
	if u, err := url.Parse(a.URL); err == nil {
		if host := u.Hostname(); host != "" {
			if net.ParseIP(host) != nil {
				add(&ips, host)
			} else {
				add(&domains, host)
			}
		}
	}
	return domains, ips, urls
}

func (a *Asset) InterceptLabel() string {
	target := a.Domain
	if target == "" {
		target = a.URL
	}
	if target == "" {
		target = a.IP
	}
	if target == "" {
		target = fmt.Sprintf("#%d", a.ID)
	}
	return fmt.Sprintf("asset #%d [%s] %s", a.ID, a.Type, target)
}

// Expired allow rules stop matching but keep whitelist mode armed. Expiry must
// never silently turn a whitelist task into an allow-everything task.
func whitelistEnforced(rules []AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

type AssetGateDecision struct {
	Allowed bool
	Reason  string
}

func allowURLHost(allow []AssetInterceptRule, raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		_, _, ok := MatchAssetInterceptRules(allow, nil, []string{host}, nil)
		return ok
	}
	_, _, ok := MatchAssetInterceptRules(allow, []string{host}, nil, nil)
	return ok
}

// whitelistAllowsTarget requires every distinct target facet to be authorized.
// A single allow-matching bound domain must not smuggle an unauthorized IP (or
// vice versa) through the gate.
func whitelistAllowsTarget(allow []AssetInterceptRule, domains, ips, urls []string) bool {
	seen := false
	coveredByExactURL := map[string]bool{}
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		seen = true
		if _, _, ok := MatchAssetInterceptRules(allow, nil, nil, []string{raw}); ok {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				coveredByExactURL[strings.ToLower(u.Hostname())] = true
			}
		}
	}
	for _, domain := range domains {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			continue
		}
		seen = true
		if coveredByExactURL[strings.ToLower(domain)] {
			continue
		}
		if _, _, ok := MatchAssetInterceptRules(allow, []string{domain}, nil, nil); !ok {
			return false
		}
	}
	for _, raw := range ips {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		seen = true
		if coveredByExactURL[strings.ToLower(raw)] {
			continue
		}
		if _, _, ok := MatchAssetInterceptRules(allow, nil, []string{raw}, nil); !ok {
			return false
		}
	}
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, _, ok := MatchAssetInterceptRules(allow, nil, nil, []string{raw}); ok {
			continue
		}
		if !allowURLHost(allow, raw) {
			return false
		}
	}
	return seen
}

func EvaluateAssetGate(blockRules, allowRules []AssetInterceptRule, domains, ips, urls []string) AssetGateDecision {
	if rule, _, ok := MatchAssetInterceptRules(blockRules, domains, ips, urls); ok {
		return AssetGateDecision{Reason: rule.Reason()}
	}
	if whitelistEnforced(allowRules) && !whitelistAllowsTarget(allowRules, domains, ips, urls) {
		return AssetGateDecision{Reason: "target is outside this task's enabled allowlist; testing is not authorized"}
	}
	return AssetGateDecision{Allowed: true}
}

type AssetInterceptHit struct {
	Asset  *Asset
	Reason string
}

func (h AssetInterceptHit) Describe() string {
	if h.Asset == nil {
		return h.Reason
	}
	return h.Asset.InterceptLabel() + ": " + h.Reason
}

// AssetTarget is the pre-persistence target surface checked by insert_assets.
type AssetTarget struct {
	Domains []string
	IPs     []string
	URLs    []string
}

func (s *AssetStore) assetGateRules(taskID int64) (block, allow []AssetInterceptRule, err error) {
	block, err = s.db.ListAssetInterceptRules()
	if err != nil {
		return nil, nil, fmt.Errorf("load global asset scope rules: %w", err)
	}
	if taskID > 0 {
		taskBlock, taskAllow, err := s.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return nil, nil, fmt.Errorf("load task %d asset scope rules: %w", taskID, err)
		}
		block = append(block, taskBlock...)
		allow = taskAllow
	}
	return block, allow, nil
}

// CheckAssetTargetsIntercept fails closed on rule-load errors. Callers must not
// perform an upsert or intent write when this method returns an error.
func (s *AssetStore) CheckAssetTargetsIntercept(taskID int64, targets []AssetTarget) ([]string, error) {
	block, allow, err := s.assetGateRules(taskID)
	if err != nil {
		return nil, err
	}
	rejected := make([]string, len(targets))
	for i, target := range targets {
		if d := EvaluateAssetGate(block, allow, target.Domains, target.IPs, target.URLs); !d.Allowed {
			label := "asset"
			for _, values := range [][]string{target.URLs, target.Domains, target.IPs} {
				if len(values) > 0 {
					label = values[0]
					break
				}
			}
			rejected[i] = label + ": " + d.Reason
		}
	}
	return rejected, nil
}

// A scoped read recognizes both legacy task_ids and durable task_scope rows.
func (s *AssetStore) CheckAssetsIntercept(taskID int64, ids []int64) ([]AssetInterceptHit, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	block, allow, err := s.assetGateRules(taskID)
	if err != nil {
		return nil, err
	}
	assets, err := s.GetByIDs(ids)
	if err != nil {
		return nil, fmt.Errorf("load assets for scope gate: %w", err)
	}
	scoped := make(map[int64]bool, len(assets))
	if taskID > 0 {
		scopedAssets, err := s.GetByIDsInScope(taskID, ids)
		if err != nil {
			return nil, fmt.Errorf("load task %d scope membership: %w", taskID, err)
		}
		for _, asset := range scopedAssets {
			scoped[asset.ID] = true
		}
	}
	found := make(map[int64]bool, len(assets))
	var hits []AssetInterceptHit
	for _, a := range assets {
		found[a.ID] = true
		if taskID > 0 && !scoped[a.ID] {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: fmt.Sprintf("asset is not associated with task %d through task_ids or task_scope; direct ids cannot cross the task boundary", taskID)})
			continue
		}
		domains, ips, urls := a.interceptCandidates()
		if d := EvaluateAssetGate(block, allow, domains, ips, urls); !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	for _, id := range ids {
		if !found[id] {
			hits = append(hits, AssetInterceptHit{Reason: fmt.Sprintf("asset #%d was not found; scope cannot be established", id)})
		}
	}
	return hits, nil
}
