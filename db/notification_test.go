package db

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"antifox/notify"
)

func openNotificationTestDB(t *testing.T) *DB {
	t.Helper()
	// Fan-out intentionally scans all pending events, so these tests need a
	// private database rather than the shared package test schema.
	d := scratchDB(t)
	keys, err := notify.LoadKeyring(t.TempDir() + "/notify-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	d.SetNotificationKeyring(keys)
	return d
}

func testChannelConfig() json.RawMessage {
	return json.RawMessage(`{"url":"https://notifications.example.com/hook","method":"POST","headers":{"Authorization":"Bearer secret-token"}}`)
}

func saveTestChannel(t *testing.T, d *DB, mode string) *NotificationChannel {
	t.Helper()
	if mode == "" {
		mode = NotifyModeRealtime
	}
	enabled := true
	channel := &NotificationChannel{
		Name: "notification-test-" + time.Now().Format("150405.000000"), Kind: notify.KindWebhook,
		Enabled: &enabled, Mode: mode, Config: testChannelConfig(), Filter: json.RawMessage(`{"min_severity":"high"}`), RatePerMin: 0,
	}
	id, err := d.SaveNotificationChannel(context.Background(), channel)
	if err != nil {
		t.Fatal(err)
	}
	channel.ID = id
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_channels WHERE id=$1`, id) })
	return channel
}

func TestNotificationCredentialsEncryptedAtRestAndLegacyReseal(t *testing.T) {
	d := openNotificationTestDB(t)
	channel := saveTestChannel(t, d, "")
	var stored string
	if err := d.QueryRow(`SELECT config::text FROM notification_channels WHERE id=$1`, channel.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "secret-token") || !strings.Contains(stored, "afenc1:v1:") {
		t.Fatalf("stored channel config is not sealed: %s", stored)
	}
	loaded, err := d.NotificationChannelByID(context.Background(), channel.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(loaded.Config), "secret-token") {
		t.Fatalf("adapter-facing config was not decrypted: %s", loaded.Config)
	}

	var legacyID int64
	if err := d.QueryRow(`INSERT INTO notification_channels(name,kind,config) VALUES($1,$2,$3) RETURNING id`,
		"legacy-notification-test", notify.KindWebhook, string(testChannelConfig())).Scan(&legacyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_channels WHERE id=$1`, legacyID) })
	legacy, err := d.NotificationChannelByID(context.Background(), legacyID)
	if err != nil || !strings.Contains(string(legacy.Config), "secret-token") {
		t.Fatalf("legacy plaintext passthrough failed: %v (%s)", err, legacy.Config)
	}
	if err := d.ResealNotificationChannels(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT config::text FROM notification_channels WHERE id=$1`, legacyID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "secret-token") || !strings.Contains(stored, "afenc1:") {
		t.Fatalf("legacy config was not resealed: %s", stored)
	}
}

func TestNotificationFanOutLeaseRetryAndHistory(t *testing.T) {
	d := openNotificationTestDB(t)
	channel := saveTestChannel(t, d, "")
	ctx := context.Background()
	eventID, err := d.AddNotificationEvent(ctx, notify.EventFindingCreated, 990001, notify.Snapshot{
		Kind: notify.EventFindingCreated, FindingID: 990001, TaskID: 7, VulnClass: "SQL injection", Severity: "high", AssetIDs: []int64{11},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_events WHERE id=$1`, eventID) })
	events, deliveries, err := d.FanOutPendingEvents(ctx, 10)
	if err != nil || events != 1 || deliveries != 1 {
		t.Fatalf("fan-out events=%d deliveries=%d err=%v", events, deliveries, err)
	}
	events, deliveries, err = d.FanOutPendingEvents(ctx, 10)
	if err != nil || events != 0 || deliveries != 0 {
		t.Fatalf("idempotent fan-out events=%d deliveries=%d err=%v", events, deliveries, err)
	}

	first, err := d.ClaimRealtimeDeliveries(ctx, channel.ID, 1, time.Minute)
	if err != nil || len(first) != 1 || first[0].Attempts != 1 || first[0].State != NotifyStateSending {
		t.Fatalf("first claim = %+v err=%v", first, err)
	}
	second, err := d.ClaimRealtimeDeliveries(ctx, channel.ID, 1, time.Minute)
	if err != nil || len(second) != 0 {
		t.Fatalf("unexpired lease was reclaimed: %+v err=%v", second, err)
	}
	if _, err := d.Exec(`UPDATE notification_deliveries SET next_attempt_at=now()-interval '1 second' WHERE id=$1`, first[0].ID); err != nil {
		t.Fatal(err)
	}
	recovered, err := d.ClaimRealtimeDeliveries(ctx, channel.ID, 1, time.Minute)
	if err != nil || len(recovered) != 1 || recovered[0].Attempts != 2 {
		t.Fatalf("expired lease recovery = %+v err=%v", recovered, err)
	}
	if err := d.RescheduleDeliveries(ctx, []int64{first[0].ID}, time.Minute, "transient"); err != nil {
		t.Fatal(err)
	}
	if err := d.FailDeliveries(ctx, []int64{first[0].ID}, "permanent"); err != nil {
		t.Fatal(err)
	}
	if err := d.RetryNotificationDelivery(ctx, first[0].ID); err != nil {
		t.Fatal(err)
	}
	items, total, err := d.ListNotificationDeliveries(ctx, NotificationDeliveryFilter{ChannelID: channel.ID, State: NotifyStatePending}, 1, 10)
	if err != nil || total != 1 || len(items) != 1 || items[0].Attempts != 0 {
		t.Fatalf("retry history items=%+v total=%d err=%v", items, total, err)
	}
	if err := d.SetNotificationChannelEnabled(ctx, channel.ID, false); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := d.QueryRow(`SELECT state FROM notification_deliveries WHERE id=$1`, first[0].ID).Scan(&state); err != nil || state != NotifyStateSkipped {
		t.Fatalf("disabled channel delivery state=%q err=%v", state, err)
	}
}

func TestNotificationDigestBatchAndDueWindow(t *testing.T) {
	d := openNotificationTestDB(t)
	channel := saveTestChannel(t, d, NotifyModeDigest)
	ctx := context.Background()
	for index := 0; index < 3; index++ {
		if _, err := d.AddNotificationEvent(ctx, notify.EventFindingCreated, int64(991000+index), notify.Snapshot{
			Kind: notify.EventFindingCreated, FindingID: int64(991000 + index), Severity: "critical",
		}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id BETWEEN 991000 AND 991002`) })
	if _, _, err := d.FanOutPendingEvents(ctx, 10); err != nil {
		t.Fatal(err)
	}
	due, err := d.DigestBatchDue(ctx, channel.ID, 30*time.Minute)
	if err != nil || due {
		t.Fatalf("new digest batch due=%v err=%v", due, err)
	}
	if _, err := d.Exec(`UPDATE notification_deliveries SET created_at=now()-interval '31 minutes' WHERE channel_id=$1`, channel.ID); err != nil {
		t.Fatal(err)
	}
	due, err = d.DigestBatchDue(ctx, channel.ID, 30*time.Minute)
	if err != nil || !due {
		t.Fatalf("aged digest batch due=%v err=%v", due, err)
	}
	batch, err := d.ClaimDigestBatch(ctx, channel.ID, 2, time.Minute)
	if err != nil || len(batch) != 2 || batch[0].BatchID == nil || batch[1].BatchID == nil || *batch[0].BatchID != *batch[1].BatchID {
		t.Fatalf("digest batch = %+v err=%v", batch, err)
	}
	var remaining int
	if err := d.QueryRow(`SELECT count(*) FROM notification_deliveries WHERE channel_id=$1 AND state=$2`, channel.ID, NotifyStatePending).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("digest remaining=%d err=%v", remaining, err)
	}
}

func TestFindingCreateAndStatusHooksEmitSnapshots(t *testing.T) {
	d := openNotificationTestDB(t)
	task, err := d.CreateTask("notification-hook-test", "notification hook test", "validate durable notifications", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := d.Exploration(task.ExplorationID).AddNode(KindFinding, map[string]any{"summary": "test finding"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, nodeID, "SQL injection", "critical", "injectable id", "evidence", "worker", []int64{11})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, nodeID)
		_, _ = d.Exec(`DELETE FROM finding_enrichment WHERE node_id=$1`, nodeID)
		_, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, findingID)
		_ = d.DeleteTask(task.ID)
	})
	var kind string
	var snapshotRaw []byte
	if err := d.QueryRow(`SELECT kind,snapshot FROM notification_events WHERE finding_id=$1 ORDER BY id DESC LIMIT 1`, nodeID).Scan(&kind, &snapshotRaw); err != nil || kind != notify.EventFindingCreated {
		t.Fatalf("finding-created event kind=%q err=%v", kind, err)
	}
	var created notify.Snapshot
	if err := json.Unmarshal(snapshotRaw, &created); err != nil || created.Severity != "critical" || created.TaskID != task.ID {
		t.Fatalf("created snapshot = %+v err=%v", created, err)
	}
	if err := d.UpdateFindingEnrichmentFields(nodeID, "Login SQL injection", "", "", "confirmed"); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateFindingEnrichmentFields(nodeID, "", "", "", "confirmed"); err != nil {
		t.Fatal(err)
	}
	var statusEvents int
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE finding_id=$1 AND kind=$2`, nodeID, notify.EventFindingStatusChanged).Scan(&statusEvents); err != nil || statusEvents != 1 {
		t.Fatalf("status event count=%d err=%v", statusEvents, err)
	}
	if err := d.QueryRow(`SELECT snapshot FROM notification_events WHERE finding_id=$1 AND kind=$2`, nodeID, notify.EventFindingStatusChanged).Scan(&snapshotRaw); err != nil {
		t.Fatal(err)
	}
	var changed notify.Snapshot
	if err := json.Unmarshal(snapshotRaw, &changed); err != nil || changed.FromStatus != "open" || changed.ToStatus != "confirmed" || changed.Name != "Login SQL injection" {
		t.Fatalf("status snapshot = %+v err=%v", changed, err)
	}
}

func TestNotificationEventFailureCannotAbortPrimaryTransaction(t *testing.T) {
	d := openNotificationTestDB(t)
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `ALTER TABLE notification_events ADD CONSTRAINT notify_test_never CHECK (false) NOT VALID`); err != nil {
		t.Skipf("could not install notification failure fixture: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`, "notify-savepoint-test", "committed"); err != nil {
		t.Fatal(err)
	}
	queued := RecordNotificationEventTx(ctx, tx, notify.EventFindingCreated, 992001, notify.Snapshot{FindingID: 992001})
	if queued {
		t.Fatal("failing notification fixture unexpectedly queued")
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("notification failure aborted primary transaction: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`ALTER TABLE notification_events DROP CONSTRAINT IF EXISTS notify_test_never`)
		_, _ = d.Exec(`DELETE FROM settings WHERE key='notify-savepoint-test'`)
	})
	var value string
	if err := d.QueryRow(`SELECT value FROM settings WHERE key='notify-savepoint-test'`).Scan(&value); err != nil || value != "committed" {
		t.Fatalf("primary write did not commit: value=%q err=%v", value, err)
	}
}

func TestFanOutFilterMismatchIsNotLost(t *testing.T) {
	d := openNotificationTestDB(t)
	ctx := context.Background()
	channel := saveTestChannel(t, d, "")
	if _, err := d.Exec(`UPDATE notification_channels SET filter='{"min_severity":"critical"}' WHERE id=$1`, channel.ID); err != nil {
		t.Fatal(err)
	}
	eventID, err := d.AddNotificationEvent(ctx, notify.EventFindingCreated, 990002, notify.Snapshot{
		Kind: notify.EventFindingCreated, FindingID: 990002, TaskID: 7, VulnClass: "XSS", Severity: "high",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_events WHERE id=$1`, eventID) })
	events, deliveries, err := d.FanOutPendingEvents(ctx, 10)
	if err != nil || events != 1 || deliveries != 0 {
		t.Fatalf("mismatched fan-out events=%d deliveries=%d err=%v", events, deliveries, err)
	}
	// Broadening the filter must re-evaluate the old event for this channel.
	if _, err := d.Exec(`UPDATE notification_channels SET filter='{"min_severity":"high"}' WHERE id=$1`, channel.ID); err != nil {
		t.Fatal(err)
	}
	events, deliveries, err = d.FanOutPendingEvents(ctx, 10)
	if err != nil || events != 1 || deliveries != 1 {
		t.Fatalf("broadened filter did not recover event: events=%d deliveries=%d err=%v", events, deliveries, err)
	}
}

func TestFanOutNewChannelSeesPendingHistory(t *testing.T) {
	d := openNotificationTestDB(t)
	ctx := context.Background()
	eventID, err := d.AddNotificationEvent(ctx, notify.EventFindingCreated, 990003, notify.Snapshot{
		Kind: notify.EventFindingCreated, FindingID: 990003, TaskID: 7, VulnClass: "XSS", Severity: "high",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_events WHERE id=$1`, eventID) })
	if events, deliveries, err := d.FanOutPendingEvents(ctx, 10); err != nil || events != 0 || deliveries != 0 {
		t.Fatalf("no-channel fan-out events=%d deliveries=%d err=%v", events, deliveries, err)
	}
	channel := saveTestChannel(t, d, "")
	events, deliveries, err := d.FanOutPendingEvents(ctx, 10)
	if err != nil || events != 1 || deliveries != 1 {
		t.Fatalf("new channel did not receive pending event: events=%d deliveries=%d err=%v", events, deliveries, err)
	}
	_ = channel
}
