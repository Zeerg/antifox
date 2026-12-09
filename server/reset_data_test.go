package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"antifox/db"
)

// The success path is not exercised here: it marks the shared dev database for a
// wipe at its next boot. The db package tests the wipe in a scratch database.
func TestResetDataRequestGuards(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil || m.pg == nil {
		t.Skipf("database unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td)
	h := s.Handler()
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)

	// A role with config:write that is not admin must still be refused.
	role, err := m.pg.UpsertRBACRole("", "reset-test-"+suffix, "", db.RBACScopeAll, []string{"config:read", "config:write"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteRBACRole(role.ID)

	token := func(roleID string) string {
		u, err := m.pg.CreateRBACUser("reset-test-"+roleID+"-"+suffix, "", "unused", true, []string{roleID})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.pg.DeleteRBACUser(u.ID) })
		tok, err := signJWT(s.jwtKey, u.ID, u.Username)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	post := func(tok string, body any) int {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "/api/settings/reset-data", bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}

	if code := post(token(role.ID), map[string]string{"confirm": resetConfirmText}); code != 403 {
		t.Errorf("non-admin with config:write: got %d, want 403", code)
	}
	admin := token(db.RBACRoleAdmin)
	if code := post(admin, map[string]string{"confirm": "reset"}); code != 400 {
		t.Errorf("wrong confirmation text: got %d, want 400", code)
	}
	if code := post(admin, map[string]string{}); code != 400 {
		t.Errorf("missing confirmation: got %d, want 400", code)
	}
	if p, err := m.pg.PendingDataReset(); err != nil || p != nil {
		t.Fatalf("a refused request left a pending reset: %+v, %v", p, err)
	}

	r := httptest.NewRequest("GET", "/api/settings/reset-data", nil)
	r.Header.Set("Authorization", "Bearer "+admin)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var out struct {
		Counts  map[string]int `json:"counts"`
		Pending bool           `json:"pending"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		t.Fatalf("GET reset-data: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := out.Counts["tasks"]; !ok || out.Pending {
		t.Errorf("GET reset-data = %+v", out)
	}
}
