package server

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"antifox/db"
)

// TestAuthorizationRoutesNeedInterceptWrite checks, through the real auth
// middleware, that widening a task's scope and managing task or global asset
// block rules need intercept permissions, not task:write or asset:write.
func TestAuthorizationRoutesNeedInterceptWrite(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer m.Close()
	if err := m.pg.BootstrapRBAC("", false); err != nil {
		t.Fatal(err)
	}
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	key := []byte("01234567890123456789012345678901")
	token := func(name string, roleIDs ...string) string {
		u, err := m.pg.CreateRBACUser(name+"-"+suffix, "", "unused", true, roleIDs)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteRBACUser(u.ID) })
		tok, err := signJWT(key, u.ID, u.Username)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	role := func(name string, perms ...string) string {
		r, err := m.pg.UpsertRBACRole("", name+"-"+suffix, "", db.RBACScopeAll, perms)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteRBACRole(r.ID) })
		return r.ID
	}
	editor := token("task-asset-editor", role("task-asset-editor", "task:read", "task:write", "asset:read", "asset:write"))
	approver := token("intercept-approver", role("intercept-approver", "task:read", "intercept:read", "intercept:write"))
	operator := token("default-operator", db.RBACRoleOperator)

	s := &Server{m: m, jwtKey: key}
	handler := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := func(tok, method, path string) int {
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}

	authorization := []struct{ method, path string }{
		{http.MethodPost, "/api/tasks/7/scope"},
		{http.MethodPost, "/api/tasks/7/intercept-rules"},
		{http.MethodPut, "/api/tasks/7/intercept-rules/3"},
		{http.MethodDelete, "/api/tasks/7/intercept-rules/3"},
		{http.MethodPost, "/api/assets/intercept/rules"},
		{http.MethodPut, "/api/assets/intercept/rules/3"},
		{http.MethodDelete, "/api/assets/intercept/rules/3"},
	}
	for _, route := range authorization {
		if got := request(editor, route.method, route.path); got != http.StatusForbidden {
			t.Errorf("task:write/asset:write user %s %s: got %d, want 403", route.method, route.path, got)
		}
		if got := request(approver, route.method, route.path); got != http.StatusNoContent {
			t.Errorf("intercept:write user %s %s: got %d, want 204", route.method, route.path, got)
		}
		if got := request(operator, route.method, route.path); got != http.StatusNoContent {
			t.Errorf("operator %s %s: got %d, want 204", route.method, route.path, got)
		}
	}

	for _, path := range []string{"/api/tasks/7/intercept-rules", "/api/assets/intercept/rules"} {
		if got := request(editor, http.MethodGet, path); got != http.StatusForbidden {
			t.Errorf("user without intercept:read GET %s: got %d, want 403", path, got)
		}
		if got := request(approver, http.MethodGet, path); got != http.StatusNoContent {
			t.Errorf("intercept:read user GET %s: got %d, want 204", path, got)
		}
	}

	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/api/tasks/7/scope"},
		{http.MethodPost, "/api/tasks/7/control"},
		{http.MethodPost, "/api/assets"},
		{http.MethodPost, "/api/companies/7/scope"},
	} {
		if got := request(editor, route.method, route.path); got != http.StatusNoContent {
			t.Errorf("task/asset edit %s %s: got %d, want 204", route.method, route.path, got)
		}
	}
}
