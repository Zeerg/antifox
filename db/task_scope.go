package db

import (
	"database/sql"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// TaskScope is one durable entry in a task's authorized asset scope. Auto rows
// record individual assets explicitly supplied by an agent; agent rows record
// deliberate additions made through add_task_scope.
type TaskScope struct {
	ID          int64  `json:"id"`
	TaskID      int64  `json:"task_id"`
	Kind        string `json:"kind"`
	CompanyID   *int64 `json:"company_id,omitempty"`
	CompanyName string `json:"company_name,omitempty"`
	Domain      string `json:"domain,omitempty"`
	Net         string `json:"net,omitempty"`
	Value       string `json:"value,omitempty"`
	Source      string `json:"source"`
	Reason      string `json:"reason,omitempty"`
}

// CoverageAsset is one in-scope asset in the untested backlog.
type CoverageAsset struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// CoverageByType contains total and tested asset counts for one asset type.
type CoverageByType struct {
	Type   string `json:"type"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// Coverage describes the in-scope asset denominator and the subset anchored to
// at least one confirmed non-origin fact or confirmed finding. Origin facts never
// count as testing. ClassGaps is the per-asset domain ledger.
type Coverage struct {
	ScopeRows   int              `json:"scope_rows"`
	Denominator int              `json:"denominator"`
	Tested      int              `json:"tested"`
	Pct         *float64         `json:"pct"`
	ByType      []CoverageByType `json:"by_type"`
	ClassGaps   *ClassCoverage   `json:"class_gaps,omitempty"`
	Note        string           `json:"note,omitempty"`
}

func stripScopeHostPort(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		return host
	}
	return value
}

func scopeHostCIDR(value string) string {
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil {
		return ""
	}
	if ip.To4() != nil {
		return ip.String() + "/32"
	}
	return ip.String() + "/128"
}

func upsertTaskScopeTx(tx interface {
	Exec(query string, args ...any) (sql.Result, error)
}, scope TaskScope) error {
	if scope.TaskID <= 0 || scope.Kind == "" {
		return nil
	}
	var companyID, domain, network, value any
	if scope.CompanyID != nil && *scope.CompanyID > 0 {
		companyID = *scope.CompanyID
	}
	if scope.Domain != "" {
		domain = scope.Domain
	}
	if scope.Net != "" {
		network = scope.Net
	}
	if scope.Value != "" {
		value = scope.Value
	}
	source := scope.Source
	if source == "" {
		source = "auto"
	}
	_, err := tx.Exec(`
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,NULLIF($8,''))
ON CONFLICT DO NOTHING`, scope.TaskID, scope.Kind, companyID, domain, network, value, source, scope.Reason)
	if err != nil {
		return fmt.Errorf("upsert task scope for task %d: %w", scope.TaskID, err)
	}
	return nil
}

// AddAutoScope conservatively records the scope implied by one explicitly
// inserted asset. Derived assets created as upsert side effects do not call this
// method, so discovery does not silently widen the authorized boundary.
func (s *AssetStore) AddAutoScope(taskID int64, assetType, domain, rawURL, ip string) error {
	if taskID <= 0 {
		return nil
	}
	scope := TaskScope{TaskID: taskID, Source: "auto", Reason: "explicitly inserted asset"}
	switch assetType {
	case "root_domain", "subdomain":
		host := DomainKey(stripScopeHostPort(domain))
		if host == "" {
			return nil
		}
		scope.Kind = assetType
		scope.Domain = host
	case "service", "endpoint":
		host := strings.TrimSpace(domain)
		if host == "" && rawURL != "" {
			host, _, _ = parseURL(normalizeURL(rawURL))
		}
		host = DomainKey(stripScopeHostPort(host))
		if host != "" && net.ParseIP(host) == nil {
			scope.Kind = "subdomain"
			scope.Domain = host
		} else {
			if ip == "" {
				ip = host
			}
			scope.Kind = "ip"
			scope.Net = scopeHostCIDR(ip)
		}
	case "ip":
		scope.Kind = "ip"
		scope.Net = scopeHostCIDR(ip)
	default:
		return nil
	}
	if scope.Domain == "" && scope.Net == "" {
		return nil
	}
	// Auto-scope is only a bootstrap for the task's first explicitly seeded
	// target. Once a task has a durable scope, agent-discovered assets must not
	// silently widen it; scope additions go through AddAgentScope (and, for
	// operator-approved changes, the API).
	return s.insertFirstScope(scope)
}

// ScopeInput is one operator/agent scope request.
type ScopeInput struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// normalizeScope validates one scope value. Agent callers may only bootstrap
// exact host/subdomain targets; broad company/root/CIDR/keyword scope requires
// the operator API (source "manual").
func (s *AssetStore) normalizeScope(scope *TaskScope) error {
	value := strings.TrimSpace(scope.Value)
	if value == "" {
		return fmt.Errorf("scope value is required")
	}
	if scope.Source == "agent" {
		switch scope.Kind {
		case "subdomain", "ip":
		default:
			return fmt.Errorf("%s scope requires operator approval", scope.Kind)
		}
		if scope.Kind == "ip" && strings.Contains(value, "/") {
			return fmt.Errorf("agent scope must be a single host; CIDR expansion requires operator approval")
		}
	}
	switch scope.Kind {
	case "company":
		var company *Company
		var err error
		if id, parseErr := strconv.ParseInt(value, 10, 64); parseErr == nil {
			company, err = s.company.GetCompany(id)
		} else {
			company, err = s.company.GetCompanyByName(value)
		}
		if err != nil {
			return fmt.Errorf("resolve scope company %q: %w", value, err)
		}
		if company == nil {
			return fmt.Errorf("scope company %q does not exist", value)
		}
		scope.CompanyID = &company.ID
	case "root_domain":
		host := DomainKey(stripScopeHostPort(value))
		root, _ := RootDomain(host)
		if root != "" {
			host = root
		}
		if host == "" || net.ParseIP(host) != nil {
			return fmt.Errorf("invalid root domain %q", value)
		}
		scope.Domain = host
	case "subdomain":
		host := DomainKey(stripScopeHostPort(value))
		if host == "" || net.ParseIP(host) != nil {
			return fmt.Errorf("invalid subdomain %q", value)
		}
		scope.Domain = host
	case "ip", "cidr":
		network := value
		if !strings.Contains(network, "/") {
			network = scopeHostCIDR(stripScopeHostPort(network))
			scope.Kind = "ip"
		} else {
			scope.Kind = "cidr"
		}
		if network == "" {
			return fmt.Errorf("invalid IP or CIDR %q", value)
		}
		_, parsed, err := net.ParseCIDR(network)
		if err != nil {
			return fmt.Errorf("invalid IP or CIDR %q: %w", value, err)
		}
		scope.Net = parsed.String()
	case "icp":
		scope.Value = strings.ToLower(strings.Join(strings.Fields(value), ""))
	case "keyword":
		scope.Value = strings.ToLower(value)
	default:
		return fmt.Errorf("unsupported scope kind %q (use company/root_domain/subdomain/ip/cidr/icp/keyword)", scope.Kind)
	}
	return nil
}

// AddAgentScopeBatch validates and stores a batch atomically. Agent callers may
// bootstrap only an empty scope, and only with exact host/subdomain targets.
// Assets linked through task_ids are carried first and count as existing scope.
func (s *AssetStore) AddAgentScopeBatch(taskID int64, entries []ScopeInput, reason, source string) ([]TaskScope, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("task_id is required")
	}
	if source == "" {
		source = "agent"
	}
	if source != "auto" && source != "agent" && source != "manual" {
		return nil, fmt.Errorf("invalid scope source %q", source)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("at least one scope entry is required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := carryTaskLinkageTx(tx, taskID); err != nil {
		return nil, err
	}
	if source == "agent" {
		var scopeRows int
		if err := tx.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&scopeRows); err != nil {
			return nil, fmt.Errorf("check existing task scope: %w", err)
		}
		if scopeRows > 0 {
			return nil, fmt.Errorf("scope expansion requires operator approval: task already has an authorized scope")
		}
	}
	out := make([]TaskScope, 0, len(entries))
	for _, entry := range entries {
		scope := TaskScope{TaskID: taskID, Kind: strings.TrimSpace(entry.Kind), Value: strings.TrimSpace(entry.Value), Source: source, Reason: strings.TrimSpace(reason)}
		if err := s.normalizeScope(&scope); err != nil {
			return nil, err
		}
		if err := upsertTaskScopeTx(tx, scope); err != nil {
			return nil, err
		}
		out = append(out, scope)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// AddAgentScope validates and stores a deliberate scope addition.
func (s *AssetStore) AddAgentScope(taskID int64, kind, value, reason, source string) (TaskScope, error) {
	scopes, err := s.AddAgentScopeBatch(taskID, []ScopeInput{{Kind: kind, Value: value}}, reason, source)
	if err != nil {
		return TaskScope{TaskID: taskID, Kind: strings.TrimSpace(kind), Source: source, Reason: strings.TrimSpace(reason)}, err
	}
	return scopes[0], nil
}

// ListTaskScope returns durable scope entries in insertion order.
func (s *AssetStore) ListTaskScope(taskID int64) ([]TaskScope, error) {
	rows, err := s.db.Query(`
SELECT ts.id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')
FROM task_scope ts
LEFT JOIN companies c ON c.id=ts.company_id
WHERE ts.task_id=$1 ORDER BY ts.id`, taskID)
	if err != nil {
		return nil, fmt.Errorf("list task scope for task %d: %w", taskID, err)
	}
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var scope TaskScope
		var companyID int64
		if err := rows.Scan(&scope.ID, &scope.Kind, &companyID, &scope.CompanyName, &scope.Domain, &scope.Net, &scope.Value, &scope.Source, &scope.Reason); err != nil {
			return nil, err
		}
		scope.TaskID = taskID
		if companyID > 0 {
			scope.CompanyID = &companyID
		}
		out = append(out, scope)
	}
	return out, rows.Err()
}

// coverageTargetCTE selects the same denominator for asset and class coverage.
// Explicitly anchored assets are included for compatibility with tasks created
// before durable scope rows existed. $1 is task id and $2 is exploration id.
const coverageTargetCTE = `
target AS (
  SELECT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  WHERE (
    (
      NOT EXISTS (SELECT 1 FROM task_scope ts0 WHERE ts0.task_id=$1)
      AND $1 = ANY(a.task_ids)
    )
    OR EXISTS (
      SELECT 1 FROM task_scope ts WHERE ts.task_id=$1 AND (
           (ts.kind='company' AND a.company_id=ts.company_id)
        OR (ts.kind='root_domain' AND a.root_domain=ts.domain)
        OR (ts.kind='subdomain' AND a.domain=ts.domain)
        OR (ts.kind IN ('ip','cidr') AND (
             ts.net >>= CASE WHEN antifox_is_inet(a.ip) THEN a.ip::inet END
             OR ts.net >>= CASE WHEN antifox_is_inet(a.domain) THEN a.domain::inet END
           ))
        OR (ts.kind='icp' AND (
             lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g'))=ts.value
             OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g'))=ts.value
           ))
        OR (ts.kind='keyword' AND EXISTS (
             SELECT 1 FROM companies c
             WHERE c.id=a.company_id AND strpos(lower(c.name), ts.value)>0
           ))
      )
    )
  )
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id
  WHERE en.exploration_id=$2 AND en.kind IN ('fact','finding') AND en.state='confirmed'
)`

// coverageEligibleIDs applies the same scope and asset-intercept decisions to
// the coverage denominator that agents face when they try to use an asset.
// Blocked or out-of-scope assets must not make a task impossible to complete.
func (s *AssetStore) coverageEligibleIDs(taskID, expID int64) ([]int64, error) {
	rows, err := s.db.Query(`WITH `+coverageTargetCTE+` SELECT id FROM target ORDER BY id`, taskID, expID)
	if err != nil {
		return nil, fmt.Errorf("load coverage targets for task %d: %w", taskID, err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if taskID <= 0 || len(ids) == 0 {
		return ids, nil
	}
	hits, err := s.CheckAssetsIntercept(taskID, ids)
	if err != nil {
		return nil, err
	}
	blocked := make(map[int64]bool, len(hits))
	for _, hit := range hits {
		if hit.Asset != nil {
			blocked[hit.Asset.ID] = true
		}
	}
	eligible := make([]int64, 0, len(ids))
	for _, id := range ids {
		if !blocked[id] {
			eligible = append(eligible, id)
		}
	}
	return eligible, nil
}

// taskAssetScopeCondition constrains an assets query to either the legacy
// task_ids association or the durable task_scope ledger. The same parameter is
// reused in both branches so a caller cannot widen scope with its own task_id.
func taskAssetScopeCondition(parameter int) string {
	return fmt.Sprintf(`(
  ($%[1]d = ANY(task_ids) AND NOT EXISTS (SELECT 1 FROM task_scope ts0 WHERE ts0.task_id=$%[1]d))
  OR EXISTS (
  SELECT 1 FROM task_scope ts
  WHERE ts.task_id=$%[1]d AND (
       (ts.kind='company' AND assets.company_id=ts.company_id)
    OR (ts.kind='root_domain' AND assets.root_domain=ts.domain)
    OR (ts.kind='subdomain' AND assets.domain=ts.domain)
    OR (ts.kind IN ('ip','cidr') AND (
         ts.net >>= CASE WHEN antifox_is_inet(assets.ip) THEN assets.ip::inet END
         OR ts.net >>= CASE WHEN antifox_is_inet(assets.domain) THEN assets.domain::inet END
       ))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(assets.icp,''), '[[:space:]]+', '', 'g'))=ts.value
         OR lower(regexp_replace(COALESCE(assets.app_icp,''), '[[:space:]]+', '', 'g'))=ts.value
       ))
    OR (ts.kind='keyword' AND EXISTS (
         SELECT 1 FROM companies scoped_company
         WHERE scoped_company.id=assets.company_id AND strpos(lower(scoped_company.name),ts.value)>0
       ))
  )
))`, parameter)
}

// TaskCoverage computes per-type asset coverage. A confirmed non-origin fact or
// confirmed finding counts as tested; fact conclusions may be positive or negative.
func (s *AssetStore) TaskCoverage(taskID, expID int64) (*Coverage, error) {
	coverage := &Coverage{ByType: []CoverageByType{}, Note: "missing dimensions indicate untested surface, not vulnerabilities"}
	if err := s.db.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&coverage.ScopeRows); err != nil {
		return nil, fmt.Errorf("count task scope rows for task %d: %w", taskID, err)
	}
	eligibleIDs, err := s.coverageEligibleIDs(taskID, expID)
	if err != nil {
		return nil, err
	}
	if len(eligibleIDs) == 0 {
		return coverage, nil
	}
	rows, err := s.db.Query(`WITH `+coverageTargetCTE+`
SELECT target.type, count(*) AS total,
       count(*) FILTER (WHERE target.id IN (SELECT asset_id FROM tested)) AS tested
FROM target WHERE target.id = ANY($3) GROUP BY target.type ORDER BY target.type`, taskID, expID, eligibleIDs)
	if err != nil {
		return nil, fmt.Errorf("compute coverage for task %d exploration %d: %w", taskID, expID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var byType CoverageByType
		if err := rows.Scan(&byType.Type, &byType.Total, &byType.Tested); err != nil {
			return nil, err
		}
		coverage.ByType = append(coverage.ByType, byType)
		coverage.Denominator += byType.Total
		coverage.Tested += byType.Tested
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if coverage.Denominator > 0 {
		pct := float64(coverage.Tested) / float64(coverage.Denominator)
		coverage.Pct = &pct
	}
	return coverage, nil
}

// ListUntestedAssets returns in-scope assets with no confirmed non-origin fact
// or confirmed finding anchor, plus the unpaginated total.
func (s *AssetStore) ListUntestedAssets(taskID, expID int64, assetType string, limit, offset int) ([]CoverageAsset, int, error) {
	if limit <= 0 {
		limit = 10
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	eligibleIDs, err := s.coverageEligibleIDs(taskID, expID)
	if err != nil {
		return nil, 0, err
	}
	if len(eligibleIDs) == 0 {
		return []CoverageAsset{}, 0, nil
	}
	args := []any{taskID, expID, eligibleIDs}
	filter := " AND target.id = ANY($3)"
	if assetType = strings.TrimSpace(assetType); assetType != "" {
		filter += " AND target.type=$4"
		args = append(args, assetType)
	}
	var total int
	if err := s.db.QueryRow(`WITH `+coverageTargetCTE+`
SELECT count(*) FROM target WHERE target.id NOT IN (SELECT asset_id FROM tested)`+filter, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count untested assets for task %d: %w", taskID, err)
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	limitPos := strconv.Itoa(len(args) + 1)
	offsetPos := strconv.Itoa(len(args) + 2)
	rows, err := s.db.Query(`WITH `+coverageTargetCTE+`
SELECT target.id, target.type, target.label FROM target
WHERE target.id NOT IN (SELECT asset_id FROM tested)`+filter+`
ORDER BY target.id LIMIT $`+limitPos+` OFFSET $`+offsetPos, pageArgs...)
	if err != nil {
		return nil, total, fmt.Errorf("list untested assets for task %d: %w", taskID, err)
	}
	defer rows.Close()
	out := []CoverageAsset{}
	for rows.Next() {
		var asset CoverageAsset
		if err := rows.Scan(&asset.ID, &asset.Type, &asset.Label); err != nil {
			return nil, total, err
		}
		out = append(out, asset)
	}
	return out, total, rows.Err()
}
