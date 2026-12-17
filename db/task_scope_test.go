package db

import (
	"reflect"
	"testing"
)

func TestDimensionsForHTTPAndNegativeMatching(t *testing.T) {
	dimensions := dimensionsForAsset("service", "https://coverage.example.com", "http")
	if len(dimensions) != 8 {
		t.Fatalf("HTTP service should have eight applicable dimensions, got %d", len(dimensions))
	}
	text := "Tested SQL injection and SSRF; no injectable parameter or outbound request target found."
	tested := testedDimensions(text, dimensions)
	if !reflect.DeepEqual(tested, []string{"injection", "ssrf"}) {
		t.Fatalf("negative conclusions should count as tested, got %v", tested)
	}
	if mentionsDimension("source review", "rce") {
		t.Fatal("rce must not match inside source")
	}
}

func TestFindingOnlyAssetCountsAsTested(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("finding coverage", "finding coverage", "finding-only coverage", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	firstID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://finding-covered.example.com", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	secondID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://finding-untested.example.com", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE domain IN ('finding-covered.example.com','finding-untested.example.com')`)
	if err := assets.AddAutoScope(task.ID, "service", "finding-covered.example.com", "https://finding-covered.example.com", ""); err != nil {
		t.Fatal(err)
	}
	// A second target is an expansion of the authorized boundary, not an
	// auto-scope side effect. Model the operator-approved ledger entry.
	if _, err := assets.AddAgentScope(task.ID, "subdomain", "finding-untested.example.com", "operator approved second target", "manual"); err != nil {
		t.Fatal(err)
	}
	exploration := d.Exploration(task.ExplorationID)
	if origin, _ := exploration.OriginFactID(); origin > 0 {
		if err := exploration.Anchor(origin, secondID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := exploration.AddNode(KindFinding, map[string]any{
		"vulnclass": "injection", "summary": "confirmed injection with reproducible evidence",
	}, 9, "confirmed", "test", []int64{firstID}); err != nil {
		t.Fatal(err)
	}

	coverage, err := assets.TaskCoverage(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Denominator != 2 || coverage.Tested != 1 {
		t.Fatalf("finding-only asset should count as tested: %+v", coverage)
	}
	untested, total, err := assets.ListUntestedAssets(task.ID, task.ExplorationID, "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(untested) != 1 || untested[0].ID != secondID {
		t.Fatalf("untested backlog should contain only the asset without fact/finding: total=%d assets=%+v", total, untested)
	}
}

func TestTaskScopeCoverageAndClassGaps(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("coverage test", "coverage test", "test the HTTP service", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	assetID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://coverage-scope.example.com", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE domain IN ('coverage-scope.example.com')`)
	if err := assets.AddAutoScope(task.ID, "service", "coverage-scope.example.com", "https://coverage-scope.example.com", ""); err != nil {
		t.Fatal(err)
	}

	untested, total, err := assets.ListUntestedAssets(task.ID, task.ExplorationID, "service", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(untested) != 1 || untested[0].ID != assetID {
		t.Fatalf("unexpected initial untested assets: total=%d assets=%+v", total, untested)
	}

	exploration := d.Exploration(task.ExplorationID)
	_, err = exploration.AddNode(KindFact, map[string]any{
		"summary": "Tested SQL injection; the reviewed parameter was not injectable.",
	}, 5, "confirmed", "test", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}

	coverage, err := assets.TaskCoverage(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Denominator != 1 || coverage.Tested != 1 || coverage.Pct == nil || *coverage.Pct != 1 {
		t.Fatalf("negative injection fact should count as asset coverage: %+v", coverage)
	}
	classCoverage, err := assets.TaskClassCoverage(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if len(classCoverage.Assets) != 1 {
		t.Fatalf("expected one asset with class gaps, got %+v", classCoverage)
	}
	ledger := classCoverage.Assets[0]
	if !reflect.DeepEqual(ledger.Tested, []string{"injection"}) {
		t.Fatalf("tested domains: got %v", ledger.Tested)
	}
	wantMissing := []string{"auth", "authz", "xss", "ssrf", "file", "logic", "exposure"}
	if !reflect.DeepEqual(ledger.Missing, wantMissing) {
		t.Fatalf("missing domains: got %v want %v", ledger.Missing, wantMissing)
	}

	untested, total, err = assets.ListUntestedAssets(task.ID, task.ExplorationID, "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 || len(untested) != 0 {
		t.Fatalf("fact anchored asset must leave untested backlog: total=%d assets=%+v", total, untested)
	}

	if _, err := exploration.AddNode(KindFact, map[string]any{
		"summary": "Tested XSS; no reflected or stored XSS was found.",
	}, 5, "confirmed", "test", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	classCoverage, err = assets.TaskClassCoverage(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(classCoverage.Assets[0].Tested, []string{"injection", "xss"}) {
		t.Fatalf("negative XSS conclusion must count as tested: %+v", classCoverage.Assets[0])
	}

	if _, err := assets.AddAgentScope(task.ID, "ip", "192.0.2.45", "unapproved expansion", "agent"); err == nil {
		t.Fatal("agent scope expansion succeeded without operator approval")
	}
	scope, err := assets.AddAgentScope(task.ID, "ip", "192.0.2.44", "test authorization", "manual")
	if err != nil {
		t.Fatal(err)
	}
	if scope.Source != "manual" || scope.Net != "192.0.2.44/32" {
		t.Fatalf("unexpected operator scope: %+v", scope)
	}
	scopes, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 2 || scopes[0].Source != "auto" || scopes[1].Source != "manual" {
		t.Fatalf("scope provenance was not durable: %+v", scopes)
	}

}

func TestAgentScopeBatchIsAtomicAndConstrained(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("scope batch", "scope batch", "verify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	scopes, err := assets.AddAgentScopeBatch(task.ID, []ScopeInput{
		{Kind: "subdomain", Value: "one.example.com"},
		{Kind: "ip", Value: "192.0.2.10"},
	}, "initial authorization", "agent")
	if err != nil || len(scopes) != 2 {
		t.Fatalf("initial batch = %+v err=%v", scopes, err)
	}
	if _, err := assets.AddAgentScopeBatch(task.ID, []ScopeInput{{Kind: "subdomain", Value: "two.example.com"}}, "expansion", "agent"); err == nil {
		t.Fatal("agent expansion of an existing scope succeeded")
	}

	other, err := d.CreateTask("scope batch rollback", "scope batch rollback", "verify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	if _, err := assets.AddAgentScopeBatch(other.ID, []ScopeInput{
		{Kind: "subdomain", Value: "one.example.com"},
		{Kind: "cidr", Value: "10.0.0.0/8"},
	}, "broad bootstrap", "agent"); err == nil {
		t.Fatal("agent CIDR bootstrap succeeded")
	}
	rows, err := assets.ListTaskScope(other.ID)
	if err != nil || len(rows) != 0 {
		t.Fatalf("failed batch partially wrote scope: %+v err=%v", rows, err)
	}
}

func TestCoverageExcludesAssetsBlockedByInterceptRules(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("coverage blocked assets", "coverage blocked assets", "verify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	allowedID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://allowed-coverage.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	blockedID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://blocked-coverage.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id IN ($1,$2)`, allowedID, blockedID)
	for _, host := range []string{"allowed-coverage.example", "blocked-coverage.example"} {
		if _, err := assets.AddAgentScope(task.ID, "subdomain", host, "authorized", "manual"); err != nil {
			t.Fatal(err)
		}
	}
	rule, err := d.CreateAssetInterceptRule("exact_domain", "blocked-coverage.example", "blocked by operator", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteAssetInterceptRule(rule.ID)
	coverage, err := assets.TaskCoverage(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	classCoverage, err := assets.TaskClassCoverageAll(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Denominator != classCoverage.AssetsTotal {
		t.Fatalf("coverage denominator %d != class assets %d", coverage.Denominator, classCoverage.AssetsTotal)
	}
	for _, asset := range classCoverage.Assets {
		if asset.AssetID == blockedID {
			t.Fatalf("blocked asset remained in coverage: %+v", classCoverage)
		}
	}
}

func TestCoverageRequiresTestLanguageOrExplicitDomains(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("coverage language", "coverage language", "verify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assetID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://coverage-language.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
	if _, err := assets.AddAgentScope(task.ID, "subdomain", "coverage-language.example", "authorized", "manual"); err != nil {
		t.Fatal(err)
	}
	exploration := d.Exploration(task.ExplorationID)
	if _, err := exploration.AddNode(KindFact, map[string]any{
		"summary": "Observed nginx version banner and Set-Cookie session header.",
	}, 5, "confirmed", "test", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	coverage, err := assets.TaskClassCoverageAll(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range coverage.Assets[0].Tested {
		if key == "auth" {
			t.Fatalf("fingerprint text falsely satisfied auth: %+v", coverage.Assets[0])
		}
	}
	if _, err := exploration.AddNode(KindFact, map[string]any{
		"summary": "observed only", "domains": []string{"auth"},
	}, 5, "confirmed", "test", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	coverage, err = assets.TaskClassCoverageAll(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, key := range coverage.Assets[0].Tested {
		if key == "auth" {
			found = true
		}
	}
	if !found {
		t.Fatalf("explicit domain tag was not honored: %+v", coverage.Assets[0])
	}
}

func TestLegacyCoverageDoesNotIncludeAnchorOnlyAssets(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("legacy coverage anchor", "legacy coverage anchor", "verify", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assetID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://anchor-only.example"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
	exploration := d.Exploration(task.ExplorationID)
	factID, err := exploration.AddNode(KindFact, map[string]any{"summary": "unrelated global fact"}, 5, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := exploration.Anchor(factID, assetID); err != nil {
		t.Fatal(err)
	}
	coverage, err := assets.TaskCoverage(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Denominator != 0 {
		t.Fatalf("anchor-only legacy asset entered coverage denominator: %+v", coverage)
	}
}
