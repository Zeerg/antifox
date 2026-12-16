package db

import (
	"fmt"
	"sort"
	"sync"
	"testing"
)

func scopeSummary(t *testing.T, assets *AssetStore, taskID int64) []string {
	t.Helper()
	scopes, err := assets.ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		out = append(out, scope.Kind+" "+scope.Domain+scope.Net)
	}
	sort.Strings(out)
	return out
}

func TestCarryTaskLinkageUsesExactHostsOnce(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("carry", "carry", "carry linkage", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := d.Exec(`UPDATE tasks SET scope_carried=false WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE domain IN ('www.carry-exact.example','carry-exact.example','sibling.carry-exact.example','198.51.100.41') OR ip IN ('198.51.100.40','2001:db8::40') OR app_name='carry exact app'`)
	mustID := func(id int64, err error) int64 {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	service := mustID(assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://www.carry-exact.example", TaskID: task.ID}))
	ipService := mustID(assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://198.51.100.41", TaskID: task.ID}))
	ipv4 := mustID(assets.UpsertIP(UpsertIPReq{IP: "198.51.100.40", TaskID: task.ID}))
	ipv6 := mustID(assets.UpsertIP(UpsertIPReq{IP: "2001:db8::40", TaskID: task.ID}))
	app := mustID(assets.UpsertApp(UpsertAppReq{Name: "carry exact app", BundleID: "example.carry.exact", TaskID: task.ID}))
	sibling := mustID(assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "sibling.carry-exact.example"}))

	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = assets.CarryTaskLinkage(task.ID)
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		"ip 198.51.100.40/32", "ip 198.51.100.41/32", "ip 2001:db8::40/128",
		"subdomain carry-exact.example", "subdomain www.carry-exact.example",
	}
	if got := scopeSummary(t, assets, task.ID); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("carried scope=%v want %v", got, want)
	}
	inScope, err := assets.GetByIDsInScope(task.ID, []int64{service, ipService, ipv4, ipv6, app, sibling})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]bool{}
	for _, asset := range inScope {
		got[asset.ID] = true
	}
	if !got[service] || !got[ipService] || !got[ipv4] || !got[ipv6] {
		t.Fatalf("carried hosts must stay in scope: %v", got)
	}
	if got[sibling] {
		t.Fatal("a carried root domain must not authorize its sibling subdomains")
	}
	if got[app] {
		t.Fatal("apps have no exact ledger form and are expected to leave scope")
	}

	if _, err := d.Exec(`DELETE FROM task_scope WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := assets.CarryTaskLinkage(task.ID); err != nil {
		t.Fatal(err)
	}
	if got := scopeSummary(t, assets, task.ID); len(got) != 0 {
		t.Fatalf("linkage is carried once per task, got %v on the second carry", got)
	}
}

func TestCarryLeavesExistingLedgerAlone(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("carry ledger", "carry ledger", "ledger exists", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	defer d.Exec(`DELETE FROM assets WHERE domain IN ('approved.carry-ledger.example','pending.carry-ledger.example')`)
	if _, err := d.Exec(`UPDATE tasks SET scope_carried=false WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := assets.AddAutoScope(task.ID, "subdomain", "approved.carry-ledger.example", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "pending.carry-ledger.example", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if err := assets.CarryTaskLinkage(task.ID); err != nil {
		t.Fatal(err)
	}
	if got := scopeSummary(t, assets, task.ID); fmt.Sprint(got) != "[subdomain approved.carry-ledger.example]" {
		t.Fatalf("task_ids of a task with a ledger include rejected assets and must not be carried, got %v", got)
	}
	var carried bool
	if err := d.QueryRow(`SELECT scope_carried FROM tasks WHERE id=$1`, task.ID).Scan(&carried); err != nil || !carried {
		t.Fatalf("carry must still be claimed: carried=%v err=%v", carried, err)
	}
}

func TestNewTaskLinkageIsNotCarried(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("no carry", "no carry", "new task", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	defer d.Exec(`DELETE FROM assets WHERE domain='new-task.carry-skip.example'`)
	if _, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "new-task.carry-skip.example", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if err := assets.CarryTaskLinkage(task.ID); err != nil {
		t.Fatal(err)
	}
	if got := scopeSummary(t, assets, task.ID); len(got) != 0 {
		t.Fatalf("a task created with the ledger must not carry task_ids, got %v", got)
	}
}

func TestConcurrentAutoScopeBootstrapsOnce(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	// Several rounds: the first one mostly opens pool connections, later rounds
	// race the writers against each other.
	for round := 0; round < 5; round++ {
		task, err := d.CreateTask("auto race", "auto race", "one first target", "", nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make([]error, 16)
		for i := range errs {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				errs[i] = assets.AddAutoScope(task.ID, "subdomain", fmt.Sprintf("race-%d.auto-scope.example", i), "", "")
			}(i)
		}
		close(start)
		wg.Wait()
		got := scopeSummary(t, assets, task.ID)
		_ = d.DeleteTask(task.ID)
		for _, err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		if len(got) != 1 {
			t.Fatalf("round %d: concurrent first inserts must bootstrap exactly one auto row, got %d: %v", round, len(got), got)
		}
	}
}
