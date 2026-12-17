package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
)

// scratchDB opens a freshly created database next to the configured one and
// drops it afterwards. The reset wipes every engagement table, so it must never
// run against the shared dev database the other tests use.
func scratchDB(t *testing.T) *DB {
	t.Helper()
	u, err := url.Parse(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("antifox_reset_test_%d", os.Getpid())
	u.Path = "/" + name
	d, err := Open(u.String())
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() {
		d.Close()
		admin := *u
		admin.Path = "/postgres"
		conn, err := sql.Open("pgx", admin.String())
		if err != nil {
			t.Errorf("drop scratch db: %v", err)
			return
		}
		defer conn.Close()
		if _, err := conn.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`); err != nil {
			t.Errorf("drop scratch db: %v", err)
		}
	})
	return d
}

func mustExec(t *testing.T, d *DB, q string, args ...any) {
	t.Helper()
	if _, err := d.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func countRows(t *testing.T, d *DB, table string) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// seedEngagement fills every table the reset is meant to empty, plus config rows
// it must keep.
func seedEngagement(t *testing.T, d *DB) {
	t.Helper()
	mustExec(t, d, `INSERT INTO companies(id, name, nkey) VALUES (10, 'Acme', 'acme')`)
	mustExec(t, d, `INSERT INTO company_scope(company_id, kind, domain, raw) VALUES (10, 'domain', 'acme.test', 'acme.test')`)
	mustExec(t, d, `INSERT INTO assets(id, type, company_id, domain) VALUES (20, 'subdomain', 10, 'app.acme.test')`)
	mustExec(t, d, `INSERT INTO explorations(id, goal) VALUES (30, 'find bugs')`)
	mustExec(t, d, `INSERT INTO tasks(id, description, goal, exploration_id, company_id) VALUES (40, 'pentest', 'find bugs', 30, 10)`)
	mustExec(t, d, `INSERT INTO exploration_nodes(id, exploration_id, kind, state) VALUES (50, 30, 'intent', 'open'), (51, 30, 'finding', 'confirmed')`)
	mustExec(t, d, `INSERT INTO exploration_edges(exploration_id, src_id, dst_id, rel) VALUES (30, 50, 51, 'yields')`)
	mustExec(t, d, `INSERT INTO exploration_anchors(node_id, asset_id) VALUES (51, 20)`)
	mustExec(t, d, `INSERT INTO activity(exploration_id, node_id, summary) VALUES (30, 50, 'ran nmap')`)
	mustExec(t, d, `INSERT INTO findings(task_id, node_id, summary) VALUES (40, 51, 'XSS')`)
	mustExec(t, d, `INSERT INTO finding_enrichment(node_id, name) VALUES (51, 'Reflected XSS')`)
	mustExec(t, d, `INSERT INTO finding_evidence(node_id, filename) VALUES (51, 'shot.png')`)
	mustExec(t, d, `INSERT INTO finding_traffic(node_id, exchange_id) VALUES (51, 'ex1')`)
	mustExec(t, d, `INSERT INTO evidence_snapshots(id, finding_id, exchange_id, request, response, request_sha256, response_sha256)
		VALUES (1, 1, 'ex1', 'request', 'response', repeat('a', 64), repeat('b', 64))`)
	mustExec(t, d, `INSERT INTO finding_evidence_bindings(finding_id, node_id, version, snapshot_id, role)
		VALUES (1, 51, 1, 1, 'proof')`)
	mustExec(t, d, `INSERT INTO finding_retests(finding_id, node_id, binding_version, outcome, comparable)
		VALUES (1, 51, 1, 'reproduced', true)`)
	mustExec(t, d, `INSERT INTO conversations(id, agent_key) VALUES (60, 'main')`)
	mustExec(t, d, `INSERT INTO conversation_activities(conversation_id, summary) VALUES (60, 'hi')`)
	mustExec(t, d, `INSERT INTO intercept_pending(conversation_id, task_id, tool_name) VALUES (60, '40', 'Bash')`)
	mustExec(t, d, `INSERT INTO reports(task_id, filename) VALUES (40, 'task-40.docx')`)
	mustExec(t, d, `INSERT INTO knowledge_docs(scope, task_id, title) VALUES ('task', 40, 'rules of engagement')`)
	mustExec(t, d, `INSERT INTO knowledge_docs(scope, title) VALUES ('global', 'OWASP notes')`)
	mustExec(t, d, `INSERT INTO knowledge_retrieval_logs(task_id, query) VALUES (40, 'xss')`)
	mustExec(t, d, `INSERT INTO scheduler_state(key, value) VALUES ('last_finding_id', '1')`)
	mustExec(t, d, `INSERT INTO agent_triggers(agent_key, last_fire) VALUES ('main', now())`)
	mustExec(t, d, `INSERT INTO llm_usage(task_id,status) VALUES ('40','ok')`)
	mustExec(t, d, `INSERT INTO llm_records(status) VALUES ('ok')`)
	mustExec(t, d, `INSERT INTO security_events(trace_id,span_id,event_type,occurred_at,prev_hash,integrity_hash)
		VALUES ('trace','span','tool.completed',now(),'prev','integrity')`)
	mustExec(t, d, `INSERT INTO sec_policy_decisions(tool_name,risk_level,decision) VALUES ('Bash','low','allow')`)
	mustExec(t, d, `INSERT INTO notification_channels(name,kind,config,filter) VALUES ('test','webhook','{}','{"task_ids":[40],"asset_ids":[20]}')`)
	mustExec(t, d, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES ('finding_created',1,'{}')`)
	mustExec(t, d, `INSERT INTO notification_deliveries(event_id,channel_id)
		SELECT e.id, c.id FROM notification_events e, notification_channels c LIMIT 1`)

	mustExec(t, d, `INSERT INTO settings(key, value) VALUES ('traffic_capture', 'true')`)
	mustExec(t, d, `INSERT INTO llm_profiles(name, format, model) VALUES ('p', 'anthropic', 'claude-opus-5-5')`)
	mustExec(t, d, `INSERT INTO intercept_rules(name, match_target, match_type, pattern, action) VALUES ('r', 'tool_name', 'string', 'Bash', 'ask')`)
	mustExec(t, d, `INSERT INTO report_templates(name) VALUES ('default')`)
	d.RecordAudit("admin", "auth", "login", "success", "", "", nil)
}

func TestWipeEngagementData(t *testing.T) {
	d := scratchDB(t)
	seedEngagement(t, d)

	kept := []string{"llm_profiles", "agents", "agent_prompts", "tools", "mcp_servers", "intercept_rules",
		"report_templates", "report_settings", "audit_logs", "rbac_roles", "rbac_permissions", "agent_triggers", "knowledge_config",
		"notification_channels"}
	before := map[string]int{}
	for _, table := range kept {
		before[table] = countRows(t, d, table)
	}

	// knowledge_chunks only exists when pgvector is installed.
	var hasChunks bool
	if err := d.QueryRow(`SELECT to_regclass('knowledge_chunks') IS NOT NULL`).Scan(&hasChunks); err != nil {
		t.Fatal(err)
	}
	if hasChunks {
		mustExec(t, d, `INSERT INTO knowledge_chunks(doc_id, content) SELECT id, title FROM knowledge_docs`)
	}

	if _, err := d.RequestDataReset("admin"); err != nil {
		t.Fatal(err)
	}
	if err := d.WipeEngagementData(); err != nil {
		t.Fatalf("WipeEngagementData: %v", err)
	}

	wiped := append(append([]string{}, engagementTruncate...), engagementDelete...)
	for _, table := range wiped {
		if n := countRows(t, d, table); n != 0 {
			t.Errorf("%s: %d rows left", table, n)
		}
	}
	for _, table := range kept {
		if n := countRows(t, d, table); n != before[table] {
			t.Errorf("%s: had %d rows, now %d", table, before[table], n)
		}
	}
	var docs []string
	rows, err := d.Query(`SELECT scope FROM knowledge_docs`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		docs = append(docs, s)
	}
	rows.Close()
	if len(docs) != 1 || docs[0] != "global" {
		t.Errorf("knowledge_docs scopes after wipe = %v, want only the global doc", docs)
	}
	if hasChunks {
		if n := countRows(t, d, "knowledge_chunks"); n != 1 {
			t.Errorf("knowledge_chunks: %d rows after wipe, want only the global doc's chunk", n)
		}
	}
	if v, ok, _ := d.GetSetting("traffic_capture"); !ok || v != "true" {
		t.Errorf("settings row lost: %q %v", v, ok)
	}
	var lastFire sql.NullTime
	if err := d.QueryRow(`SELECT last_fire FROM agent_triggers`).Scan(&lastFire); err != nil || lastFire.Valid {
		t.Errorf("agent_triggers.last_fire = %v (%v), want NULL", lastFire, err)
	}

	// New rows start from id 1 again, so the UI shows a fresh numbering.
	var companyID, expID, taskID int64
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ('New', 'new') RETURNING id`).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO explorations(goal) VALUES ('g') RETURNING id`).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO tasks(description, goal, exploration_id) VALUES ('d', 'g', $1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	if companyID != 1 || expID != 1 || taskID != 1 {
		t.Errorf("ids after wipe: company=%d exploration=%d task=%d, want 1", companyID, expID, taskID)
	}

	var scopedFilter string
	var scopedEnabled bool
	if err := d.QueryRow(`SELECT filter::text, enabled FROM notification_channels WHERE name='test'`).Scan(&scopedFilter, &scopedEnabled); err != nil {
		t.Fatal(err)
	}
	if scopedEnabled || !strings.Contains(scopedFilter, `"task_ids": []`) || !strings.Contains(scopedFilter, `"asset_ids": []`) {
		t.Errorf("scoped notification channel was not neutralized: enabled=%v filter=%s", scopedEnabled, scopedFilter)
	}

	if p, err := d.PendingDataReset(); err != nil || p != nil {
		t.Errorf("pending after wipe = %v, %v; want none", p, err)
	}
	if r, err := d.LastDataResetResult(); err != nil || r == nil || !r.OK {
		t.Errorf("last result = %+v, %v; want ok", r, err)
	}
}

func TestFailDataResetClearsPendingAndRecordsError(t *testing.T) {
	d := scratchDB(t)
	if _, err := d.RequestDataReset("admin"); err != nil {
		t.Fatal(err)
	}
	if p, err := d.PendingDataReset(); err != nil || p == nil || p.By != "admin" {
		t.Fatalf("pending = %+v, %v", p, err)
	}
	if err := d.FailDataReset(errors.New("disk full")); err != nil {
		t.Fatal(err)
	}
	if p, _ := d.PendingDataReset(); p != nil {
		t.Errorf("pending still set after failure")
	}
	r, err := d.LastDataResetResult()
	if err != nil || r == nil || r.OK || r.Error != "disk full" {
		t.Errorf("last result = %+v, %v; want the failure", r, err)
	}
}
