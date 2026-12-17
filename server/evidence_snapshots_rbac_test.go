package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"antifox/db"
)

func TestEvidenceSnapshotContentPermissions(t *testing.T) {
	for _, test := range []struct {
		method, path string
		want         []string
	}{
		{http.MethodGet, "/api/findings/7/snapshots", []string{"finding:read", "traffic:read"}},
		{http.MethodHead, "/api/findings/7/snapshots", []string{"finding:read", "traffic:read"}},
		{http.MethodPost, "/api/findings/7/snapshots", []string{"finding:write", "finding:read", "traffic:read"}},
		{http.MethodPost, "/api/findings/7/retest", []string{"finding:write", "finding:read", "traffic:read"}},
		{http.MethodGet, "/api/findings/7", []string{"finding:read"}},
		{http.MethodGet, "/api/findings/7/traffic", []string{"finding:read"}},
		{http.MethodHead, "/api/findings/7/traffic", []string{"finding:read"}},
		{http.MethodPost, "/api/findings/7/traffic", []string{"finding:write", "traffic:read"}},
		{http.MethodDelete, "/api/findings/7/traffic/abc", []string{"finding:delete"}},
		{http.MethodGet, "/api/traffic", []string{"traffic:read"}},
	} {
		got := permissionsForRequest(test.method, test.path)
		if strings.Join(got, ",") != strings.Join(test.want, ",") {
			t.Errorf("%s %s permissions=%v want %v", test.method, test.path, got, test.want)
		}
	}
}

// A role that may read and write findings but not traffic must not read captured
// exchanges through the finding snapshot routes, nor copy them into evidence by
// linking; adding traffic:read restores both.
func TestEvidenceSnapshotRoutesRequireTrafficReadPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Registered first so it runs after the role and user cleanups below.
	t.Cleanup(func() { _ = m.Close() })
	if err := m.pg.BootstrapRBAC("", false); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("evidence rbac", "evidence rbac", "verify snapshot permissions", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskRecordID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{
		"vulnclass": "authorization", "severity": "high", "summary": "object access",
	}, 9, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.AddFinding(taskRecordID, nodeID, "authorization", "high", "object access", "proof", "test", nil); err != nil {
		t.Fatal(err)
	}
	const marker = "session=captured-secret-cookie"
	request := "GET /api/objects/7 HTTP/1.1\nHost: target.example\nCookie: " + marker + "\n\n"
	exchanges := &fakeExchangeGetter{exchanges: map[string][2]string{
		"proof":  {request, "HTTP/1.1 200 OK\n\n{\"owner\":\"victim\"}"},
		"retest": {request, "HTTP/1.1 200 OK\n\n{\"owner\":\"victim\"}"},
		"link":   {request, "HTTP/1.1 200 OK\n\n{\"owner\":\"victim\"}"},
	}}
	if _, err := bindExchangeSnapshot(m.pg, exchanges, nodeID, "proof", db.EvidenceRoleProof, "", 0); err != nil {
		t.Fatal(err)
	}

	s := New(context.Background(), m, t.TempDir(), t.TempDir())
	s.evidenceExchanges = exchanges
	h := s.Handler()
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	tokenFor := func(name string, perms []string) string {
		role, err := m.pg.UpsertRBACRole("", name+"-"+suffix, "", db.RBACScopeAll, perms)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteRBACRole(role.ID) })
		u, err := m.pg.CreateRBACUser(name+"-"+suffix, "", "unused", true, []string{role.ID})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteRBACUser(u.ID) })
		tok, err := signJWT(s.jwtKey, u.ID, u.Username)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	findingOnly := tokenFor("finding-only", []string{"finding:read", "finding:write"})
	withTraffic := tokenFor("finding-traffic", []string{"finding:read", "finding:write", "traffic:read"})

	base := "/api/findings/" + strconv.FormatInt(nodeID, 10)
	do := func(token, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	evidenceVersion := func() int64 {
		version, _, err := m.pg.FindingEvidenceVersions(nodeID)
		if err != nil {
			t.Fatal(err)
		}
		return version
	}
	bindingCount := func() int {
		bindings, err := m.pg.ListFindingEvidenceBindings(nodeID)
		if err != nil {
			t.Fatal(err)
		}
		return len(bindings)
	}

	routes := []struct {
		method, path, body string
		want               int
		returnsContent     bool
	}{
		{http.MethodGet, base + "/snapshots", "", http.StatusOK, true},
		{http.MethodPost, base + "/snapshots", `{"exchange_id":"proof","role":"supporting"}`, http.StatusCreated, true},
		{http.MethodPost, base + "/retest", `{"exchange_id":"retest","outcome":"reproduced"}`, http.StatusCreated, true},
		{http.MethodPost, base + "/traffic", `{"exchange_ids":["link"]}`, http.StatusOK, false},
	}
	for _, route := range routes {
		before, beforeBindings := evidenceVersion(), bindingCount()
		rec := do(findingOnly, route.method, route.path, route.body)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s without traffic:read = %d, want 403; body=%s", route.method, route.path, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "traffic:read") {
			t.Errorf("%s %s was refused for a reason other than traffic:read: %s", route.method, route.path, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), marker) {
			t.Errorf("%s %s without traffic:read leaked captured content", route.method, route.path)
		}
		if after := evidenceVersion(); after != before {
			t.Errorf("%s %s without traffic:read advanced evidence version %d -> %d", route.method, route.path, before, after)
		}
		if after := bindingCount(); after != beforeBindings {
			t.Errorf("%s %s without traffic:read copied evidence: bindings %d -> %d", route.method, route.path, beforeBindings, after)
		}
	}
	for _, route := range routes {
		before := evidenceVersion()
		rec := do(withTraffic, route.method, route.path, route.body)
		if rec.Code != route.want {
			t.Errorf("%s %s with traffic:read = %d, want %d; body=%s", route.method, route.path, rec.Code, route.want, rec.Body.String())
		}
		if route.returnsContent && !strings.Contains(rec.Body.String(), marker) {
			t.Errorf("%s %s with traffic:read did not return the captured content; body=%s", route.method, route.path, rec.Body.String())
		}
		if route.method == http.MethodPost && evidenceVersion() <= before {
			t.Errorf("%s %s with traffic:read did not bind evidence", route.method, route.path)
		}
	}
}
