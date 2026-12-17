package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"antifox/db"
	"antifox/notify"
)

func TestNotifyTokenBucketRefillsAndCaps(t *testing.T) {
	n := &Notifier{buckets: map[int64]*notifyBucket{}}
	now := time.Unix(1000, 0)
	if got := n.takeTokens(1, 2, 5, now); got != 2 {
		t.Fatalf("initial tokens = %d, want 2", got)
	}
	if got := n.takeTokens(1, 2, 5, now); got != 0 {
		t.Fatalf("empty bucket returned %d", got)
	}
	if got := n.takeTokens(1, 2, 5, now.Add(30*time.Second)); got != 1 {
		t.Fatalf("30-second refill = %d, want 1", got)
	}
	if got := n.takeTokens(1, 2, 5, now.Add(90*time.Second)); got != 2 {
		t.Fatalf("refill cap = %d, want 2", got)
	}
	if got := n.takeTokens(2, 0, 100, now); got != notifyUnlimitedBurstPerTick {
		t.Fatalf("unlimited burst = %d, want %d", got, notifyUnlimitedBurstPerTick)
	}
	if got := n.takeTokens(2, 0, 0, now); got != 0 {
		t.Fatalf("zero request returned %d", got)
	}
}

func TestNotifyDigestAndLeaseBudgets(t *testing.T) {
	tokens, claimLimit := digestTickPlan()
	if tokens != 1 || claimLimit != db.MaxDigestBatchSize {
		t.Fatalf("digest plan tokens=%d claim=%d", tokens, claimLimit)
	}
	if notifyMaxSendsPerChannelPerTick*notifySendTimeout >= notifyLease {
		t.Fatal("single-channel send budget can exceed its lease")
	}
}

func TestParseSnapshotUsesEventKindAndRejectsMissing(t *testing.T) {
	delivery := &db.NotificationDelivery{ID: 7, EventKind: notify.EventFindingStatusChanged, Snapshot: json.RawMessage(`{"finding_id":42}`)}
	snapshot, err := parseSnapshot(delivery)
	if err != nil || snapshot.Kind != notify.EventFindingStatusChanged || snapshot.FindingID != 42 {
		t.Fatalf("snapshot = %+v err=%v", snapshot, err)
	}
	delivery.Snapshot = nil
	if _, err := parseSnapshot(delivery); err == nil {
		t.Fatal("empty snapshot accepted")
	}
	delivery.Snapshot = json.RawMessage(`broken`)
	if _, err := parseSnapshot(delivery); err == nil {
		t.Fatal("malformed snapshot accepted")
	}
}

func TestExcludeDeliveriesPreservesOnlyIncludedPointers(t *testing.T) {
	a, b, c := &db.NotificationDelivery{ID: 1}, &db.NotificationDelivery{ID: 2}, &db.NotificationDelivery{ID: 3}
	excluded := excludeDeliveries([]*db.NotificationDelivery{a, b, c}, []*db.NotificationDelivery{b})
	if len(excluded) != 2 || excluded[0] != a || excluded[1] != c {
		t.Fatalf("excluded = %+v", excluded)
	}
}

func TestNotifyChannelDTOMasksCredentials(t *testing.T) {
	dto := toNotifyChannelDTO(&db.NotificationChannel{
		ID: 1, Name: "test", Kind: notify.KindWebhook,
		Config: json.RawMessage(`{"url":"https://example.com/hook?token=url-secret","headers":{"Authorization":"Bearer header-secret"}}`),
		Filter: json.RawMessage(`{}`),
	})
	encoded, err := json.Marshal(dto)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"url-secret", "header-secret"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("channel DTO leaked %q: %s", secret, encoded)
		}
	}
	if len(dto.SecretKeys) == 0 {
		t.Fatal("channel DTO did not declare credential fields")
	}
}

func TestNotifyAdminOnlyRejectsNonAdminAndCustomRoles(t *testing.T) {
	s := &Server{}
	called := false
	handler := s.notifyAdminOnly(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})
	for _, access := range []*db.RBACAccess{
		nil,
		{Roles: []db.RBACRole{{ID: "custom-admin-looking-role", Name: "notification manager"}}},
		{Roles: []db.RBACRole{{ID: db.RBACRoleOperator}}},
	} {
		called = false
		req := httptest.NewRequest(http.MethodGet, "/api/notify/meta", nil)
		if access != nil {
			req = req.WithContext(context.WithValue(req.Context(), accessCtxKey, access))
		}
		recorder := httptest.NewRecorder()
		handler(recorder, req)
		if recorder.Code != http.StatusForbidden || called {
			t.Fatalf("non-admin access roles=%v code=%d called=%v", access, recorder.Code, called)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/notify/meta", nil)
	req = req.WithContext(context.WithValue(req.Context(), accessCtxKey, &db.RBACAccess{Roles: []db.RBACRole{{ID: db.RBACRoleAdmin}}}))
	recorder := httptest.NewRecorder()
	handler(recorder, req)
	if recorder.Code != http.StatusNoContent || !called {
		t.Fatalf("admin access code=%d called=%v", recorder.Code, called)
	}
}

func TestNotifyChannelDTOExposesConfigError(t *testing.T) {
	ch := &db.NotificationChannel{ID: 1, Name: "broken", Kind: "webhook", Config: []byte(`{}`), ConfigError: "key unavailable"}
	dto := toNotifyChannelDTO(ch)
	if dto.ConfigError != "key unavailable" {
		t.Fatalf("config_error missing from DTO: %+v", dto)
	}
}
