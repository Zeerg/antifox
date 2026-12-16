package db

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// TestDimension identifies one security problem domain in the coverage ledger.
type TestDimension struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

// ClassDimensionCoverage aggregates tested and applicable asset counts for one
// problem domain.
type ClassDimensionCoverage struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// AssetClassCoverage is one asset's domain ledger. Negative conclusions count
// as tested when their fact text names the domain.
type AssetClassCoverage struct {
	AssetID int64    `json:"asset_id"`
	Label   string   `json:"label"`
	Type    string   `json:"type"`
	Tested  []string `json:"tested"`
	Missing []string `json:"missing"`
}

// ClassCoverage is a planning ledger, not a vulnerability assessment.
type ClassCoverage struct {
	Dimensions     []ClassDimensionCoverage `json:"dimensions"`
	Assets         []AssetClassCoverage     `json:"assets"`
	AssetsTotal    int                      `json:"assets_total"`
	AssetsWithGaps int                      `json:"assets_with_gaps"`
	Truncated      bool                     `json:"truncated"`
}

type testDimension struct {
	key     string
	label   string
	aliases []string
}

var (
	dimAuth = testDimension{key: "auth", label: "Authentication and sessions", aliases: []string{
		"auth", "authentication", "login", "session", "jwt", "token", "oauth", "sso",
		"weak password", "default password", "credential", "2fa", "mfa", "captcha",
		"brute force", "lockout", "registration", "reset password", "cookie",
	}}
	dimAuthz = testDimension{key: "authz", label: "Authorization and access control", aliases: []string{
		"authz", "authorization", "access control", "idor", "bola", "bfla",
		"unauthorized access", "privilege", "privilege escalation", "rbac", "tenant",
		"horizontal access", "vertical access", "permission bypass",
	}}
	dimInjection = testDimension{key: "injection", label: "Injection and code execution", aliases: []string{
		"injection", "sqli", "sql injection", "nosql", "command injection", "code execution",
		"rce", "ssti", "template injection", "ldap injection", "xpath injection",
		"ognl", "spel", "crlf", "header injection", "log4j",
	}}
	dimXSS = testDimension{key: "xss", label: "Cross-site scripting", aliases: []string{
		"xss", "cross-site scripting", "cross site scripting", "<script",
	}}
	dimSSRF = testDimension{key: "ssrf", label: "Server-side request forgery", aliases: []string{
		"ssrf", "server-side request forgery", "server side request forgery",
		"cloud metadata", "169.254.169.254",
	}}
	dimFile = testDimension{key: "file", label: "Files and deserialization", aliases: []string{
		"file upload", "upload", "file download", "path traversal", "directory traversal",
		"lfi", "rfi", "file inclusion", "xxe", "external entity", "arbitrary file",
		"file read", "file write", "deserialization", "unserialize",
	}}
	dimLogic = testDimension{key: "logic", label: "Business logic and races", aliases: []string{
		"business logic", "logic flaw", "race condition", "mass assignment", "payment",
		"order workflow", "coupon", "replay", "purchase limit", "concurrency",
	}}
	dimExposure = testDimension{key: "exposure", label: "Information exposure and configuration", aliases: []string{
		"exposure", "information disclosure", "sensitive information", "data leak", "backup",
		".git", ".env", "swagger", "actuator", "debug", "directory listing", "robots",
		"source code", "misconfiguration", "cors", "host header", "cache", "open redirect",
		"default page", "error page", "stack trace",
	}}
	dimService = testDimension{key: "service", label: "Services and known vulnerabilities", aliases: []string{
		"port scan", "open port", "nmap", "service detection", "banner", "version", "cve",
		"weak password", "default password", "unauthorized access", "redis", "mongodb",
		"mysql", "ftp", "smb", "rdp", "ssh", "docker", "kubernetes", "k8s", "nacos",
		"rabbitmq", "elasticsearch", "jenkins", "tomcat",
	}}
)

var dimensionByKey = map[string]testDimension{
	dimAuth.key: dimAuth, dimAuthz.key: dimAuthz, dimInjection.key: dimInjection,
	dimXSS.key: dimXSS, dimSSRF.key: dimSSRF, dimFile.key: dimFile,
	dimLogic.key: dimLogic, dimExposure.key: dimExposure, dimService.key: dimService,
}

func pickDimensions(keys ...string) []testDimension {
	out := make([]testDimension, 0, len(keys))
	for _, key := range keys {
		out = append(out, dimensionByKey[key])
	}
	return out
}

func dimensionsForAsset(assetType, rawURL, serviceType string) []testDimension {
	switch {
	case assetType == "endpoint":
		return pickDimensions("authz", "injection", "xss", "ssrf", "file", "logic")
	case rawURL != "" || serviceType == "http" || serviceType == "https":
		return pickDimensions("auth", "authz", "injection", "xss", "ssrf", "file", "logic", "exposure")
	case assetType == "app":
		return pickDimensions("auth", "authz", "logic", "exposure")
	default:
		return pickDimensions("service", "exposure")
	}
}

// mentionsDimension uses token boundaries for ASCII aliases so short names such
// as rce do not match unrelated words such as source.
func mentionsDimension(text, alias string) bool {
	for offset := 0; ; {
		index := strings.Index(text[offset:], alias)
		if index < 0 {
			return false
		}
		index += offset
		startOK := index == 0 || !isASCIINameByte(text[index-1])
		end := index + len(alias)
		endOK := end >= len(text) || !isASCIINameByte(text[end])
		if startOK && endOK {
			return true
		}
		offset = index + 1
	}
}

func isASCIINameByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9'
}

func testedDimensions(text string, dimensions []testDimension) []string {
	text = strings.ToLower(text)
	tested := make([]string, 0, len(dimensions))
	for _, dimension := range dimensions {
		for _, alias := range dimension.aliases {
			if mentionsDimension(text, alias) {
				tested = append(tested, dimension.key)
				break
			}
		}
	}
	return tested
}

const classCoverageAssetCap = 10

type classAssetAgg struct {
	id          int64
	typ         string
	label       string
	rawURL      string
	serviceType string
	explicit    map[string]bool
	text        strings.Builder
}

// testLanguageRe distinguishes an actual test conclusion from an incidental
// keyword in a fingerprint or response. The coverage gate only trusts explicit
// domain tags or facts that say a test/verification was performed.
var testLanguageRe = regexp.MustCompile(`(?i)\b(test|tested|testing|check|checked|checking|verify|verified|verifying|probe|probed|probing|scan|scanned|scanning|review|reviewed|reviewing|confirm|confirmed|confirming|found|vulnerable|not vulnerable|negative)\b`)

func parseDomainTags(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var tags []string
	if json.Unmarshal([]byte(raw), &tags) != nil {
		return nil
	}
	return tags
}

// TaskClassCoverage derives the domain matrix from confirmed fact/finding text
// anchored to each in-scope asset. A missing domain means there is no recorded
// conclusion; it does not imply that the asset is vulnerable.
func (s *AssetStore) TaskClassCoverage(taskID, expID int64) (*ClassCoverage, error) {
	return s.taskClassCoverage(taskID, expID, classCoverageAssetCap)
}

// TaskClassCoverageAll is the uncapped variant used by completion gates and the
// deterministic coverage backstop. The planner-facing overview stays capped.
func (s *AssetStore) TaskClassCoverageAll(taskID, expID int64) (*ClassCoverage, error) {
	return s.taskClassCoverage(taskID, expID, 0)
}

func (s *AssetStore) taskClassCoverage(taskID, expID int64, cap int) (*ClassCoverage, error) {
	out := &ClassCoverage{Dimensions: []ClassDimensionCoverage{}, Assets: []AssetClassCoverage{}}
	if taskID <= 0 || expID <= 0 {
		return out, nil
	}
	eligibleIDs, err := s.coverageEligibleIDs(taskID, expID)
	if err != nil {
		return nil, err
	}
	if len(eligibleIDs) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(`WITH `+coverageTargetCTE+`
SELECT target.id, target.type, target.label, COALESCE(a.url,''), COALESCE(a.service_type,''),
       COALESCE(left(en.payload->>'vulnclass',120),''),
       COALESCE(left(en.payload->>'summary',1200),''),
       COALESCE(left(en.payload->>'detail',1200),''),
       COALESCE(left(en.payload->>'evidence',600),''),
       COALESCE(left(f.summary,1200),''),
       COALESCE(en.kind,''),
       COALESCE(en.payload->>'confidence',''),
       COALESCE(en.payload->'domains','[]'::jsonb)::text
FROM target
JOIN assets a ON a.id=target.id
LEFT JOIN exploration_anchors ea ON ea.asset_id=target.id
LEFT JOIN exploration_nodes en ON en.id=ea.node_id
     AND en.exploration_id=$2 AND en.kind IN ('fact','finding') AND en.state='confirmed'
LEFT JOIN findings f ON f.node_id=en.id
WHERE target.id = ANY($3)
ORDER BY target.id`, taskID, expID, eligibleIDs)
	if err != nil {
		return nil, fmt.Errorf("compute class coverage for task %d exploration %d: %w", taskID, expID, err)
	}
	defer rows.Close()

	aggs := map[int64]*classAssetAgg{}
	var order []int64
	for rows.Next() {
		var id int64
		var typ, label, rawURL, serviceType, vulnClass, summary, detail, evidence, findingSummary string
		var kind, confidence, domainsRaw string
		if err := rows.Scan(&id, &typ, &label, &rawURL, &serviceType, &vulnClass, &summary, &detail, &evidence, &findingSummary, &kind, &confidence, &domainsRaw); err != nil {
			return nil, err
		}
		agg := aggs[id]
		if agg == nil {
			agg = &classAssetAgg{id: id, typ: typ, label: label, rawURL: rawURL, serviceType: serviceType, explicit: map[string]bool{}}
			aggs[id] = agg
			order = append(order, id)
		}
		settled := !strings.EqualFold(strings.TrimSpace(confidence), "inferred")
		if settled {
			for _, key := range parseDomainTags(domainsRaw) {
				if _, ok := dimensionByKey[key]; ok {
					agg.explicit[key] = true
				}
			}
		}
		switch kind {
		case "finding":
			// A confirmed finding is itself evidence that the domain was
			// exercised, so its vulnclass/summary may carry the domain.
			for _, part := range []string{vulnClass, summary, detail, evidence, findingSummary} {
				if part != "" {
					agg.text.WriteString(part)
					agg.text.WriteByte('\n')
				}
			}
		case "fact":
			// Legacy facts without explicit domain tags only count when they
			// actually describe a test/verification. This keeps fingerprints
			// and raw response keywords from satisfying the completion gate.
			if settled && testLanguageRe.MatchString(summary+"\n"+detail) {
				for _, part := range []string{vulnClass, summary, detail, findingSummary} {
					if part != "" {
						agg.text.WriteString(part)
						agg.text.WriteByte('\n')
					}
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	dimTotals := map[string]*ClassDimensionCoverage{}
	var dimOrder []string
	candidates := []AssetClassCoverage{}
	for _, id := range order {
		agg := aggs[id]
		dimensions := dimensionsForAsset(agg.typ, agg.rawURL, agg.serviceType)
		if len(dimensions) == 0 {
			continue
		}
		out.AssetsTotal++
		tested := testedDimensions(agg.text.String(), dimensions)
		testedSet := map[string]bool{}
		for _, key := range tested {
			testedSet[key] = true
		}
		for _, dimension := range dimensions {
			if agg.explicit[dimension.key] {
				testedSet[dimension.key] = true
			}
		}
		for _, dimension := range dimensions {
			total := dimTotals[dimension.key]
			if total == nil {
				total = &ClassDimensionCoverage{Key: dimension.key, Label: dimension.label}
				dimTotals[dimension.key] = total
				dimOrder = append(dimOrder, dimension.key)
			}
			total.Total++
			if testedSet[dimension.key] {
				total.Tested++
			}
		}
		testedOut := make([]string, 0, len(dimensions))
		missing := make([]string, 0, len(dimensions))
		for _, dimension := range dimensions {
			if testedSet[dimension.key] {
				testedOut = append(testedOut, dimension.key)
			} else {
				missing = append(missing, dimension.key)
			}
		}
		if len(missing) > 0 {
			candidates = append(candidates, AssetClassCoverage{
				AssetID: agg.id, Label: agg.label, Type: agg.typ, Tested: testedOut, Missing: missing,
			})
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		left, right := aggs[candidates[i].AssetID], aggs[candidates[j].AssetID]
		leftHostOnly := left.typ != "endpoint" && left.rawURL == "" && left.serviceType != "http" && left.serviceType != "https"
		rightHostOnly := right.typ != "endpoint" && right.rawURL == "" && right.serviceType != "http" && right.serviceType != "https"
		if leftHostOnly != rightHostOnly {
			return !leftHostOnly
		}
		if len(candidates[i].Missing) != len(candidates[j].Missing) {
			return len(candidates[i].Missing) > len(candidates[j].Missing)
		}
		return candidates[i].AssetID < candidates[j].AssetID
	})
	out.AssetsWithGaps = len(candidates)
	if cap > 0 && len(candidates) > cap {
		candidates = candidates[:cap]
		out.Truncated = true
	}
	out.Assets = candidates
	for _, key := range dimOrder {
		out.Dimensions = append(out.Dimensions, *dimTotals[key])
	}
	sort.SliceStable(out.Dimensions, func(i, j int) bool {
		return out.Dimensions[i].Key < out.Dimensions[j].Key
	})
	return out, nil
}
