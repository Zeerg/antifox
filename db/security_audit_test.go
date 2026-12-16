package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"antifox/security/audit"
)

func auditScratchDSN(t *testing.T) string {
	t.Helper()
	u, err := url.Parse(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("antifox_audit_test_%d_%d", os.Getpid(), time.Now().UnixNano())
	u.Path = "/" + name
	t.Cleanup(func() {
		admin := *u
		admin.Path = "/postgres"
		conn, err := sql.Open("pgx", admin.String())
		if err != nil {
			t.Errorf("open scratch database cleanup: %v", err)
			return
		}
		defer conn.Close()
		if _, err := conn.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`); err != nil {
			t.Errorf("drop scratch database: %v", err)
		}
	})
	return u.String()
}

func openAuditScratch(t *testing.T, dsn string) *DB {
	t.Helper()
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres scratch database unavailable (%v) - skipping", err)
	}
	return d
}

func TestSecurityEventRestartRedactionExportAndTamperDetection(t *testing.T) {
	dsn := auditScratchDSN(t)
	d := openAuditScratch(t, dsn)
	ctx := context.Background()
	// Simulate a database created before security_events existed, then reopen to apply the additive migration.
	if _, err := d.Exec(`DROP TABLE security_events`); err != nil {
		t.Fatal(err)
	}
	d.RecordAudit("operator", "task", "legacy", "success", "", "preserved", nil)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	d = openAuditScratch(t, dsn)

	const taskID = "audit-restart-task"
	traceID := audit.NewTraceID()
	ids := make([]int64, 0, 4)
	for i := 0; i < 4; i++ {
		ev := &audit.Event{
			TraceID: traceID, TaskID: taskID, Agent: "worker", Type: audit.TypeToolRequested,
			Attributes: map[string]any{
				"index": i, "authorization": "Bearer test-secret-value", "note": "comma,value",
			},
		}
		id, err := d.AppendSecurityEvent(ctx, ev)
		if err != nil {
			t.Fatalf("append event %d: %v", i, err)
		}
		ids = append(ids, id)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening runs the idempotent migration and must retain both the new chain
	// and the pre-existing platform audit log.
	d = openAuditScratch(t, dsn)
	defer d.Close()
	var legacy int
	if err := d.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='legacy'`).Scan(&legacy); err != nil || legacy != 1 {
		t.Fatalf("legacy audit_logs migration: count=%d err=%v", legacy, err)
	}
	if _, err := d.AppendSecurityEvent(ctx, &audit.Event{
		TraceID: traceID, TaskID: taskID, Agent: "worker", Type: audit.TypeModelCall,
		Attributes: map[string]any{"llm_usage_id": 1, "input_tokens": 10},
	}); err != nil {
		t.Fatalf("append after restart: %v", err)
	}
	verification, err := d.VerifySecurityChain(ctx)
	if err != nil || !verification.Valid || verification.Checked != 5 {
		t.Fatalf("restart verification: %+v err=%v", verification, err)
	}
	timeline, err := d.TaskTimeline(ctx, taskID, 100)
	if err != nil || len(timeline) != 5 {
		t.Fatalf("timeline: len=%d err=%v", len(timeline), err)
	}
	if strings.Contains(string(timeline[0].Attributes), "test-secret-value") || !strings.Contains(string(timeline[0].Attributes), "[redacted]") {
		t.Fatalf("stored attributes were not redacted: %s", timeline[0].Attributes)
	}
	for i := 1; i < len(timeline); i++ {
		if timeline[i-1].ID >= timeline[i].ID {
			t.Fatal("timeline is not oldest first")
		}
	}

	var jsonl bytes.Buffer
	count, err := d.ExportSecurityEvents(ctx, &jsonl, "jsonl", SecurityEventFilter{TaskID: taskID})
	if err != nil || count != 5 {
		t.Fatalf("JSONL export: count=%d err=%v", count, err)
	}
	lines := strings.Split(strings.TrimSpace(jsonl.String()), "\n")
	if len(lines) != 5 || strings.Contains(jsonl.String(), "test-secret-value") {
		t.Fatalf("unexpected JSONL export: %s", jsonl.String())
	}
	var first SecurityEvent
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil || first.ID != timeline[0].ID {
		t.Fatalf("JSONL order/content: first=%+v err=%v", first, err)
	}

	var csvOut bytes.Buffer
	count, err = d.ExportSecurityEvents(ctx, &csvOut, "csv", SecurityEventFilter{TaskID: taskID})
	if err != nil || count != 5 {
		t.Fatalf("CSV export: count=%d err=%v", count, err)
	}
	records, err := csv.NewReader(&csvOut).ReadAll()
	if err != nil || len(records) != 6 {
		t.Fatalf("CSV parse: rows=%d err=%v", len(records), err)
	}
	if records[1][9] != string(timeline[0].Attributes) || !strings.Contains(records[1][9], "comma,value") {
		t.Fatalf("CSV did not preserve JSON attributes: %q", records[1][9])
	}

	if _, err := d.Exec(`UPDATE security_events SET severity='critical' WHERE id=$1`, ids[2]); err != nil {
		t.Fatal(err)
	}
	verification, err = d.VerifySecurityChain(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if verification.Valid || verification.BrokenAt != ids[2] {
		t.Fatalf("tampered row was not identified: %+v", verification)
	}
}

func TestSecurityEventConcurrentWritersDoNotForkChain(t *testing.T) {
	d := openAuditScratch(t, auditScratchDSN(t))
	defer d.Close()
	ctx := context.Background()
	const writers = 12
	const perWriter = 8

	start := make(chan struct{})
	errCh := make(chan error, writers*perWriter)
	var wg sync.WaitGroup
	for writer := 0; writer < writers; writer++ {
		wg.Add(1)
		go func(writer int) {
			defer wg.Done()
			<-start
			for i := 0; i < perWriter; i++ {
				_, err := d.AppendSecurityEvent(ctx, &audit.Event{
					TraceID: audit.NewTraceID(), TaskID: "concurrent", Agent: fmt.Sprintf("worker-%d", writer),
					Type: audit.TypeToolCompleted, Attributes: map[string]any{"sequence": i},
				})
				if err != nil {
					errCh <- fmt.Errorf("writer %d event %d: %w", writer, i, err)
				}
			}
		}(writer)
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}

	verification, err := d.VerifySecurityChain(ctx)
	if err != nil || !verification.Valid || verification.Checked != writers*perWriter {
		t.Fatalf("concurrent chain verification: %+v err=%v", verification, err)
	}
	var forks int
	if err := d.QueryRow(`SELECT count(*) FROM (
    SELECT prev_hash FROM security_events GROUP BY prev_hash HAVING count(*) > 1
) duplicated`).Scan(&forks); err != nil || forks != 0 {
		t.Fatalf("chain forks=%d err=%v", forks, err)
	}
}

func TestSecurityEventRejectsInvalidInput(t *testing.T) {
	d := openAuditScratch(t, auditScratchDSN(t))
	defer d.Close()
	if _, err := d.AppendSecurityEvent(context.Background(), &audit.Event{Type: "unknown"}); err == nil {
		t.Fatal("unknown event type accepted")
	}
	if _, err := d.ExportSecurityEvents(context.Background(), &bytes.Buffer{}, "xml", SecurityEventFilter{}); err == nil {
		t.Fatal("unknown export format accepted")
	}
}
