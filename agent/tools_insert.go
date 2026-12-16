package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"strings"

	"antifox/db"
	actool "antifox/engine/tool"
	"antifox/knowledge"
)

// =====================================================================
// Unified asset insertion tools
// =====================================================================

// SetAssetStore wires the asset store and company store onto this ToolSet
// so the insert_assets, add_company_scope, and list_assets tools are active.
func (t *ToolSet) SetAssetStore(as *db.AssetStore, cs *db.CompanyStore) {
	t.as = as
	t.cs = cs
	if t.kb == nil && as != nil { // server-level ToolSet (nil ExplorationStore): wire KB off the asset store's DB
		t.kb = knowledge.NewService(as.DB())
	}
}

// assetInputItem is one element of the insert_assets "assets" array.
type assetInputItem struct {
	Type string `json:"type"` // root_domain|ip|subdomain|app|service|endpoint

	// ---- root_domain / subdomain ----
	Domain      string   `json:"domain"`
	ICP         string   `json:"icp"`
	RecordType  string   `json:"record_type"`
	RecordValue []string `json:"record_value"`

	// ---- ip ----
	IP           string           `json:"ip"`
	BoundDomains []string         `json:"bound_domains"`
	OpenPorts    []db.PortService `json:"open_ports"`

	// ---- app ----
	AppName     string `json:"app_name"`
	BundleID    string `json:"bundle_id"`
	Category    string `json:"category"`
	Description string `json:"description"`
	AppICP      string `json:"app_icp"`
	CompanyID   *int64 `json:"company_id"` // explicit company link (app only; others auto-attribute via scope)

	// ---- service (http) ----
	URL           string           `json:"url"`
	Technologies  []string         `json:"technologies"`
	StatusCode    *int             `json:"status_code"`
	ContentLength *int64           `json:"content_length"`
	PageTitle     string           `json:"page_title"`
	FaviconMMH3   string           `json:"favicon_mmh3"`
	Auth          []map[string]any `json:"auth"`
	ServiceName   string           `json:"service_name"`
	ServiceIP     string           `json:"service_ip"` // optional enrichment IP

	// ---- service (other) ----
	Port  int    `json:"port"`
	Proto string `json:"proto"`

	// ---- endpoint ----
	Method string           `json:"method"`
	Params []map[string]any `json:"params"`
}

func assetInputTarget(item assetInputItem) db.AssetTarget {
	target := db.AssetTarget{Domains: []string{item.Domain}, IPs: []string{item.IP, item.ServiceIP}, URLs: []string{item.URL}}
	target.Domains = append(target.Domains, item.BoundDomains...)
	for _, value := range item.RecordValue {
		if net.ParseIP(value) != nil {
			target.IPs = append(target.IPs, value)
		} else {
			target.Domains = append(target.Domains, value)
		}
	}
	if u, err := url.Parse(item.URL); err == nil && u.Hostname() != "" {
		if net.ParseIP(u.Hostname()) != nil {
			target.IPs = append(target.IPs, u.Hostname())
		} else {
			target.Domains = append(target.Domains, u.Hostname())
		}
	}
	return target
}

// insertAssets is the unified insert_assets agent tool.
func (t *ToolSet) insertAssets() actool.CoreTool {
	return writeTool(
		"insert_assets",
		"Immediately batch-insert newly discovered assets into the asset store. Multiple asset types can be submitted in one call: root_domain/ip/subdomain/app/service/endpoint.\n"+
			"Field reference per asset type:\n"+
			"• root_domain: domain (root domain, required), icp (ICP registration, optional)\n"+
			"• ip: ip (IP address, required), bound_domains ([domains]), open_ports ([{port,service}])\n"+
			"• subdomain: domain (subdomain, required), record_type (A/AAAA/CNAME etc.), record_value (record values), icp (optional)\n"+
			"• app: app_name (app name, required), bundle_id (optional), category, description, app_icp, company_id (owning company id, optional)\n"+
			"• service(http): url (required), technologies ([fingerprints]), status_code, content_length, page_title, favicon_mmh3, auth ([{type,username,password,...}]), service_ip\n"+
			"• service(other): service_name (required), ip or domain (at least one), port (required), auth ([...])\n"+
			"• endpoint: url (required), method (required), params ([{location,name,value,type}]), service_ip\n"+
			"auth/technologies/params are [append-merged] — they never overwrite existing values.\n"+
			"Returns: {results:[{index,id,type}], errors:[{index,error}]}",
		obj(map[string]any{
			"task_id": intp("task id association (accepted only when the tool has no bound task; task-bound agents always use their current task)"),
			"assets": map[string]any{
				"type":        "array",
				"description": "asset array — each element is one asset record",
				"items": obj(map[string]any{
					"type": map[string]any{
						"type":        "string",
						"enum":        []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"},
						"description": "asset type",
					},
					// root_domain / subdomain
					"domain":      str("root domain or subdomain (required for root_domain/subdomain)"),
					"icp":         str("ICP registration number (optional)"),
					"record_type": str("DNS record type: A/AAAA/CNAME/MX etc. (subdomain, optional)"),
					"record_value": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "list of DNS record values (subdomain, optional, e.g. [\"1.2.3.4\",\"2.3.4.5\"])",
					},
					// ip
					"ip": str("IP address (required for ip type; optional for service/endpoint to link an IP)"),
					"bound_domains": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "list of domains bound to this IP (ip type, optional)",
					},
					"open_ports": map[string]any{
						"type":        "array",
						"description": "list of open ports (ip type, optional)",
						"items": obj(map[string]any{
							"port":    intp("port number"),
							"service": str("service name, e.g. http/ssh/mysql (optional)"),
						}, "port"),
					},
					// app
					"app_name":    str("app name (required for app type)"),
					"bundle_id":   str("Bundle ID (app type, optional)"),
					"category":    str("app category (optional)"),
					"description": str("app description (optional)"),
					"app_icp":     str("app ICP registration (optional)"),
					"company_id":  intp("owning company id (app type, optional; apps cannot be auto-attributed via scope — must be explicit. id comes from add_company_scope)"),
					// service (http)
					"url":         str("full URL including scheme and port (required for HTTP services; service_type auto-set to http)"),
					"status_code": intp("HTTP response status code, e.g. 200/301/403/404 (optional)"),
					"content_length": map[string]any{
						"type":        "integer",
						"description": "HTTP response body byte count (optional)",
					},
					"page_title":   str("page <title> content (optional)"),
					"favicon_mmh3": str("favicon MMH3 hash (optional)"),
					"technologies": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "fingerprint/tech-stack list, e.g. [\"Nginx\",\"Vue\",\"Bootstrap\"] (optional)",
					},
					"auth": map[string]any{
						"type":        "array",
						"description": "discovered auth info list — each entry has fields like type/username/password (optional, appended not overwritten)",
						"items":       map[string]any{"type": "object"},
					},
					// service (other, non-HTTP)
					"service_name": str("service name, e.g. ssh/mysql/redis (required for non-HTTP service)"),
					"port":         intp("port number (required for non-HTTP service)"),
					// endpoint
					"method": str("HTTP method: GET/POST/PUT/PATCH/DELETE etc. (required for endpoint)"),
					"params": map[string]any{
						"type":        "array",
						"description": "request parameter list — each entry has location(query/body/header/path)/name/value/type (optional, appended not overwritten)",
						"items":       map[string]any{"type": "object"},
					},
				}, "type"),
			},
		}, "assets"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("insert_assets not enabled: AssetStore not initialized"), nil
			}
			var a struct {
				Assets []assetInputItem `json:"assets"`
				TaskID int64            `json:"task_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			// A task-bound agent cannot select another task's rules or asset
			// association. Explicit task_id is accepted only for server-level tools
			// that have no bound task.
			taskID := t.taskID
			if taskID == 0 {
				taskID = a.TaskID
			}
			// Carry existing task_ids linkage before this batch links new assets,
			// so neither the batch nor its upsert side effects enter the ledger.
			if err := t.as.CarryTaskLinkage(taskID); err != nil {
				return actool.Errorf("asset scope gate failed closed; no assets were written: " + err.Error()), nil
			}
			targets := make([]db.AssetTarget, len(a.Assets))
			for i, item := range a.Assets {
				targets[i] = assetInputTarget(item)
			}
			rejected, err := t.as.CheckAssetTargetsIntercept(taskID, targets)
			if err != nil {
				return actool.Errorf("asset scope gate failed closed; no assets were written: " + err.Error()), nil
			}

			type result struct {
				Index int    `json:"index"`
				ID    int64  `json:"id"`
				Type  string `json:"type"`
			}
			type errEntry struct {
				Index int    `json:"index"`
				Error string `json:"error"`
			}

			var results []result
			var errs []errEntry
			var scopePending []int

			for i, item := range a.Assets {
				if rejected[i] != "" {
					errs = append(errs, errEntry{Index: i, Error: "asset scope gate rejected insertion: " + rejected[i]})
					continue
				}
				typ := strings.TrimSpace(item.Type)
				var id int64
				var err error

				switch typ {
				case "root_domain":
					id, err = t.as.UpsertRootDomain(db.UpsertRootDomainReq{
						Domain: item.Domain,
						ICP:    item.ICP,
						TaskID: taskID,
					})

				case "ip":
					id, err = t.as.UpsertIP(db.UpsertIPReq{
						IP:           item.IP,
						BoundDomains: item.BoundDomains,
						OpenPorts:    item.OpenPorts,
						TaskID:       taskID,
					})

				case "subdomain":
					id, err = t.as.UpsertSubdomain(db.UpsertSubdomainReq{
						Domain:      item.Domain,
						RecordType:  item.RecordType,
						RecordValue: item.RecordValue,
						ICP:         item.ICP,
						TaskID:      taskID,
					})

				case "app":
					id, err = t.as.UpsertApp(db.UpsertAppReq{
						Name:        item.AppName,
						BundleID:    item.BundleID,
						Category:    item.Category,
						Description: item.Description,
						ICP:         item.AppICP,
						CompanyID:   item.CompanyID,
						TaskID:      taskID,
					})

				case "service":
					// distinguish HTTP vs other by presence of url
					if item.URL != "" {
						// agent may send "ip" or "service_ip" for the enrichment IP; accept both
						svcIP := item.ServiceIP
						if svcIP == "" {
							svcIP = item.IP
						}
						id, err = t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
							URL:           item.URL,
							Technologies:  item.Technologies,
							StatusCode:    item.StatusCode,
							ContentLength: item.ContentLength,
							PageTitle:     item.PageTitle,
							FaviconMMH3:   item.FaviconMMH3,
							Auth:          item.Auth,
							IP:            svcIP,
							TaskID:        taskID,
						})
					} else {
						id, err = t.as.UpsertOtherService(db.UpsertOtherServiceReq{
							Domain:      item.Domain,
							IP:          item.IP,
							Port:        item.Port,
							ServiceName: item.ServiceName,
							Auth:        item.Auth,
							TaskID:      taskID,
						})
					}

				case "endpoint":
					id, err = t.as.UpsertEndpoint(db.UpsertEndpointReq{
						URL:    item.URL,
						Method: item.Method,
						Params: item.Params,
						IP:     item.ServiceIP,
						TaskID: taskID,
					})

				default:
					errs = append(errs, errEntry{Index: i, Error: "unknown type: " + typ})
					continue
				}

				if err != nil {
					errs = append(errs, errEntry{Index: i, Error: err.Error()})
					continue
				}
				results = append(results, result{Index: i, ID: id, Type: typ})
				t.writes.Assets++
				t.anchorOwner(id)
				// Only this top-level item enters auto scope. Assets derived inside
				// upsert side effects deliberately do not widen task scope.
				svcIP := item.ServiceIP
				if svcIP == "" {
					svcIP = item.IP
				}
				if err := t.as.AddAutoScope(taskID, typ, item.Domain, item.URL, svcIP); err != nil {
					errs = append(errs, errEntry{Index: i, Error: "scope bootstrap failed: " + err.Error()})
					continue
				}
				if taskID > 0 {
					hits, scopeErr := t.as.CheckAssetsIntercept(taskID, []int64{id})
					if scopeErr != nil {
						errs = append(errs, errEntry{Index: i, Error: "scope verification failed: " + scopeErr.Error()})
					} else if len(hits) > 0 {
						scopePending = append(scopePending, i)
					}
				}
			}

			out := map[string]any{
				"results": results,
				"errors":  errs,
			}
			if len(scopePending) > 0 {
				out["scope_pending"] = scopePending
				out["scope_message"] = "additional targets require operator scope approval; use the task scope API or add them before the first target"
			}
			return jsonResult(out)
		},
	)
}

// addCompanyScope writes to company_scope table and triggers asset attribution.
func (t *ToolSet) addCompanyScope() actool.CoreTool {
	return writeTool(
		"add_company_scope",
		"Add root domains / IPs / CIDR ranges to a company's [asset scope] — once added, the system automatically claims all matching assets (existing + future).\n"+
			"Company names are unique: created if absent, reused if existing (the scope is merged in).\n"+
			"scope is one entry per line: root domain / single IP / CIDR range (e.g. 1.2.3.0/24).\n"+
			"Always provide reason — the attribution basis (whois/cert/ASN etc.).\n"+
			"Guardrails: bare TLDs and overly wide ranges are rejected (IPv4 <= /16, IPv6 <= /32); illegal lines are skipped and reported in errors.",
		obj(map[string]any{
			"company": str("company name (created if absent, reused if existing; names are unique)"),
			"scope":   str("asset scope, one per line: root domain / IP / CIDR"),
			"reason":  str("attribution basis (evidence/source) — required"),
			"logo":    str("company logo URL (optional; only applies when creating a company)"),
		}, "company", "scope"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("add_company_scope not enabled: CompanyStore not initialized"), nil
			}
			var a struct {
				Company string `json:"company"`
				Scope   string `json:"scope"`
				Reason  string `json:"reason"`
				Logo    string `json:"logo"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Company) == "" {
				return actool.Errorf("company must not be empty"), nil
			}
			companyID, _, err := t.cs.UpsertCompany(a.Company, a.Logo)
			if err != nil {
				return actool.Errorf("failed to create/get company: " + err.Error()), nil
			}
			lines := splitLines(a.Scope)
			added, skipped, invalid, errMsgs := t.cs.AddScope(companyID, lines, a.Reason)
			out := map[string]any{
				"company_id": companyID,
				"added":      added,
				"skipped":    skipped,
				"invalid":    invalid,
			}
			if len(errMsgs) > 0 {
				out["errors"] = errMsgs
			}
			return jsonResult(out)
		},
	)
}

// listAssets lets an agent query the asset table.
func (t *ToolSet) listAssets() actool.CoreTool {
	return readTool(
		"list_assets",
		"Query assets associated with the current task (or the global store when no task is bound). Supports DSL expression search, direct fetch by id/ids, and paging. Direct ids and every DSL branch are task-scoped and cannot read another task's assets.\n"+
			"DSL syntax: field=value fuzzy (ILIKE) | field==value exact | field!=value exclusion | port>80 numeric comparison | bare word = full-text fuzzy.\n"+
			"Logic: AND / OR keywords (AND binds tighter than OR), parentheses for grouping.\n"+
			"Asset type is filtered by the separate type parameter — there is no type field in the DSL.\n"+
			"Constraint: when id/ids are not passed, dsl must be non-empty — unconditional queries over all assets are not allowed; a query condition is required.\n"+
			"Fields:\n"+
			"  domain      domain name (root/sub/service domain)\n"+
			"  root_domain root domain (only subdomain/service assets have it)\n"+
			"  ip          IPv4/IPv6 address\n"+
			"  url         full URL (service/endpoint)\n"+
			"  page_title  page title (HTTP service)\n"+
			"  icp         ICP registration number (root domain)\n"+
			"  service_name service name (non-HTTP service)\n"+
			"  app_name    app name (app type)\n"+
			"  method      HTTP method (endpoint type, e.g. GET/POST)\n"+
			"  service_type HTTP service type: http|other\n"+
			"  record_type DNS record type (subdomain, e.g. A/CNAME)\n"+
			"  technology  fingerprint/tech stack (array field; = fuzzy, == exact)\n"+
			"  port        port number (integer, supports > >= < <=)\n"+
			"  status_code HTTP status code (integer, supports > >= < <=)\n"+
			"  company_id  owning company id (integer)\n"+
			"  task_id     source task id (integer)\n"+
			"Examples: status_code>=400 AND technology=shiro\n"+
			"      method==POST AND url=/api/admin\n"+
			"      icp=110000 OR icp=310000\n"+
			"      (port==80 OR port==443) AND technology=nginx",
		obj(map[string]any{
			"dsl":    str(`DSL query expression — see the tool description. Must be non-empty when id/ids are not passed. E.g.: status_code>=400 technology=shiro / method==POST url=/api/admin`),
			"type":   str("asset type filter: root_domain|ip|subdomain|app|service|endpoint (separate field, stacks with dsl; type alone is not sufficient — dsl is still required)"),
			"id":     intp("fetch a single asset by id directly (optional, mutually exclusive with dsl/type)"),
			"ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "fetch multiple assets by id directly (optional, mutually exclusive with dsl/type)"},
			"limit":  intp("return limit, default 10 (optional)"),
			"offset": intp("page offset, default 0 (optional)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_assets not enabled: AssetStore not initialized"), nil
			}
			var a struct {
				DSL    string  `json:"dsl"`
				Type   string  `json:"type"`
				ID     int64   `json:"id"`
				IDs    []int64 `json:"ids"`
				Limit  int     `json:"limit"`
				Offset int     `json:"offset"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Limit <= 0 {
				a.Limit = 10
			}

			var assets []*db.Asset
			var err error
			switch {
			case a.ID > 0 && t.taskID > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, []int64{a.ID})
			case a.ID > 0:
				assets, err = t.as.GetByIDs([]int64{a.ID})
			case len(a.IDs) > 0 && t.taskID > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, a.IDs)
			case len(a.IDs) > 0:
				assets, err = t.as.GetByIDs(a.IDs)
			case a.DSL != "" && t.taskID > 0:
				assets, err = t.as.QueryDSLInScope(t.taskID, a.DSL, a.Type, a.Limit, a.Offset)
			case a.DSL != "":
				assets, err = t.as.QueryDSL(a.DSL, a.Type, a.Limit, a.Offset)
			default:
				return actool.Errorf("dsl must not be empty when id/ids are not passed: unconditional queries over all assets are not allowed — provide a query condition"), nil
			}
			if err != nil {
				return actool.Errorf("DSL error: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"count":  len(assets),
				"assets": assets,
			})
		},
	)
}

// listCompanies lets an agent enumerate companies with their scope + asset count.
func (t *ToolSet) listCompanies() actool.CoreTool {
	return readTool(
		"list_companies",
		"List the [companies] in the asset store with their asset scope and claimed-asset counts. For viewing which companies exist "+
			"and getting a company_id (for linking apps in insert_assets, filtering by company_id in list_assets)."+
			"Optional search filters by company name (case-insensitive); empty returns all.",
		obj(map[string]any{
			"search": str("fuzzy filter by company name (optional, case-insensitive); empty returns all"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("list_companies not enabled: CompanyStore not initialized"), nil
			}
			var a struct {
				Search string `json:"search"`
			}
			_ = json.Unmarshal(in, &a)
			cos, err := t.cs.ListCompanies()
			if err != nil {
				return actool.Errorf("failed to query companies: " + err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Search))
			type companyOut struct {
				ID         int64    `json:"id"`
				Name       string   `json:"name"`
				AssetCount int      `json:"asset_count"`
				Scope      []string `json:"scope"`
			}
			out := make([]companyOut, 0, len(cos))
			for _, c := range cos {
				if q != "" && !strings.Contains(strings.ToLower(c.Name), q) {
					continue
				}
				scope := make([]string, 0, len(c.Scope))
				for _, r := range c.Scope {
					scope = append(scope, r.Raw)
				}
				out = append(out, companyOut{ID: c.ID, Name: c.Name, AssetCount: c.AssetCount, Scope: scope})
			}
			return jsonResult(map[string]any{"count": len(out), "companies": out})
		},
	)
}

// splitLines splits a multi-line string into non-empty trimmed lines.
func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// WorkerTools returns the tool set for a work agent.
func (t *ToolSet) WorkerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.listFindings(), t.listFacts(), t.nodeDetail(), t.expandDigest(),
		t.addFinding(), t.recordFact(), t.submitDeliverable(),
		// cross-work retrieval
		t.searchAllWorkerTraces(), t.listWorkerTraces(), t.getWorkerTrace(),
		// asset management (handlers guard nil store internally)
		t.insertAssets(), t.addCompanyScope(), t.listAssets(), t.listCompanies(),
		// knowledge base (global + this task); nil store guarded internally
		t.searchKnowledge(), t.listKnowledgeCategories(),
	}
}

// MainAgentTools returns the human-interface tool set.
func (t *ToolSet) MainAgentTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(), t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.addHint(), t.addIntent(), t.setConstraints(),
		// asset management (handlers guard nil store internally)
		t.insertAssets(), t.addCompanyScope(), t.listAssets(), t.addTaskScope(), t.listUntestedAssets(),
		// knowledge base (global + this task)
		t.searchKnowledge(), t.listKnowledgeCategories(),
	}
}

// AllDomainTools returns the union of all domain tools across all agent types,
// deduped by name (mainagent order wins). Used by the server to build a registry
// for injecting domain tools into agents (Auto, custom) that don't own a per-task
// ToolSet. The caller provides real stores; tools are callable at taskID=0 scope.
func (t *ToolSet) AllDomainTools() []actool.CoreTool {
	seen := map[string]bool{}
	var out []actool.CoreTool
	all := append(append(t.MainAgentTools(), t.PlannerTools()...), t.WorkerTools()...)
	for _, tool := range all {
		if !seen[tool.Name()] {
			seen[tool.Name()] = true
			out = append(out, tool)
		}
	}
	return out
}
