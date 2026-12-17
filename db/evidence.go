package db

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrEvidenceTampered        = errors.New("evidence snapshot hash verification failed")
	ErrStaleEvidenceReport     = errors.New("report evidence version is stale")
	ErrComparableEvidence      = errors.New("fixed requires a verification request comparable to baseline or proof evidence")
	ErrEvidenceBindingNotFound = errors.New("evidence binding not found")
	ErrEvidenceImmutable       = errors.New("immutable evidence prevents hard delete; use soft delete")
	ErrVerificationReused      = errors.New("verification exchange was already used for a retest")
	ErrVerificationNotFresh    = errors.New("fixed retest requires a verification capture taken after the baseline evidence")
)

const (
	EvidenceRoleBaseline     = "baseline"
	EvidenceRoleProof        = "proof"
	EvidenceRoleVerification = "verification"
	EvidenceRoleSupporting   = "supporting"
)

// EvidenceSnapshot owns its request/response bytes. exchange_id is provenance only:
// snapshot reads and hash verification never consult the mutable traffic store.
type EvidenceSnapshot struct {
	ID             int64     `json:"id"`
	FindingID      int64     `json:"finding_id"`
	ExchangeID     string    `json:"exchange_id"`
	Request        []byte    `json:"-"`
	Response       []byte    `json:"-"`
	RequestSHA256  string    `json:"request_sha256"`
	ResponseSHA256 string    `json:"response_sha256"`
	CreatedAt      time.Time `json:"created_at"`
	CapturedAt     time.Time `json:"captured_at,omitempty"`
}

// EvidenceBinding is one immutable version of a finding's evidence set.
type EvidenceBinding struct {
	FindingID  int64             `json:"finding_id"`
	NodeID     int64             `json:"node_id"`
	Version    int64             `json:"version"`
	SnapshotID int64             `json:"snapshot_id"`
	Role       string            `json:"role"`
	Notes      string            `json:"notes"`
	SortOrder  int               `json:"sort_order"`
	CreatedAt  time.Time         `json:"created_at"`
	Snapshot   *EvidenceSnapshot `json:"snapshot"`
	Outcome    string            `json:"outcome,omitempty"`
}

// FindingRetest records the outcome separately from the verification snapshot.
type FindingRetest struct {
	ID             int64     `json:"id"`
	FindingID      int64     `json:"finding_id"`
	NodeID         int64     `json:"node_id"`
	BindingVersion int64     `json:"binding_version"`
	Outcome        string    `json:"outcome"`
	Comparable     bool      `json:"comparable"`
	AutoTriaged    bool      `json:"auto_triaged"`
	CreatedAt      time.Time `json:"created_at"`
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// VerifyEvidenceSnapshot recomputes both hashes on every read that can feed a
// report or a retest decision. Hash comparison is constant time.
func VerifyEvidenceSnapshot(s *EvidenceSnapshot) error {
	if s == nil {
		return fmt.Errorf("%w: snapshot is missing", ErrEvidenceTampered)
	}
	requestHash := sha256Hex(s.Request)
	responseHash := sha256Hex(s.Response)
	if subtle.ConstantTimeCompare([]byte(requestHash), []byte(s.RequestSHA256)) != 1 ||
		subtle.ConstantTimeCompare([]byte(responseHash), []byte(s.ResponseSHA256)) != 1 {
		return fmt.Errorf("%w: snapshot %d", ErrEvidenceTampered, s.ID)
	}
	return nil
}

func validEvidenceRole(role string) bool {
	switch role {
	case EvidenceRoleBaseline, EvidenceRoleProof, EvidenceRoleVerification, EvidenceRoleSupporting:
		return true
	default:
		return false
	}
}

type rowQueryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

func insertEvidenceSnapshot(q rowQueryer, findingID int64, exchangeID string, request, response []byte, capturedAt time.Time) (*EvidenceSnapshot, error) {
	snapshot := &EvidenceSnapshot{
		FindingID: findingID, ExchangeID: strings.TrimSpace(exchangeID),
		Request: append([]byte(nil), request...), Response: append([]byte(nil), response...),
		RequestSHA256: sha256Hex(request), ResponseSHA256: sha256Hex(response),
	}
	var captured any
	if !capturedAt.IsZero() {
		snapshot.CapturedAt = capturedAt.UTC()
		captured = snapshot.CapturedAt
	}
	if err := q.QueryRow(`INSERT INTO evidence_snapshots
		(finding_id, exchange_id, request, response, request_sha256, response_sha256, captured_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, created_at`, findingID, snapshot.ExchangeID,
		snapshot.Request, snapshot.Response, snapshot.RequestSHA256, snapshot.ResponseSHA256, captured).
		Scan(&snapshot.ID, &snapshot.CreatedAt); err != nil {
		return nil, err
	}
	return snapshot, nil
}

// BindFindingEvidence copies an exchange into immutable storage and advances the
// finding's evidence version in the same transaction. The finding row lock
// serializes concurrent binders so versions cannot fork.
func (d *DB) BindFindingEvidence(nodeID int64, exchangeID, role, notes string, sortOrder int, request, response []byte) (*EvidenceBinding, error) {
	return d.BindFindingEvidenceAt(nodeID, exchangeID, role, notes, sortOrder, request, response, time.Time{})
}

// BindFindingEvidenceAt additionally records when the traffic was captured, so
// remediation checks can distinguish a fresh retest from an old capture.
func (d *DB) BindFindingEvidenceAt(nodeID int64, exchangeID, role, notes string, sortOrder int, request, response []byte, capturedAt time.Time) (*EvidenceBinding, error) {
	if nodeID <= 0 || strings.TrimSpace(exchangeID) == "" {
		return nil, fmt.Errorf("bind evidence: finding node and exchange id are required")
	}
	if !validEvidenceRole(role) {
		return nil, fmt.Errorf("bind evidence: invalid role %q", role)
	}
	if len(request) == 0 || len(response) == 0 {
		return nil, fmt.Errorf("bind evidence: request and response captures are required")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, fmt.Errorf("bind evidence: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var findingID int64
	if err := tx.QueryRow(`SELECT id FROM findings WHERE node_id=$1 ORDER BY id DESC LIMIT 1 FOR UPDATE`, nodeID).Scan(&findingID); err != nil {
		return nil, fmt.Errorf("bind evidence: finding %d: %w", nodeID, err)
	}
	var version int64
	if err := tx.QueryRow(`SELECT COALESCE(evidence_version,0)+1 FROM findings WHERE id=$1`, findingID).Scan(&version); err != nil {
		return nil, fmt.Errorf("bind evidence: next version: %w", err)
	}
	snapshot, err := insertEvidenceSnapshot(tx, findingID, exchangeID, request, response, capturedAt)
	if err != nil {
		return nil, fmt.Errorf("bind evidence: insert snapshot: %w", err)
	}
	binding := &EvidenceBinding{FindingID: findingID, NodeID: nodeID, Version: version,
		SnapshotID: snapshot.ID, Role: role, Notes: notes, SortOrder: sortOrder, Snapshot: snapshot}
	if err := tx.QueryRow(`INSERT INTO finding_evidence_bindings
		(finding_id, node_id, version, snapshot_id, role, notes, sort_order)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING created_at`, findingID, nodeID, version,
		snapshot.ID, role, notes, sortOrder).Scan(&binding.CreatedAt); err != nil {
		return nil, fmt.Errorf("bind evidence: insert version %d: %w", version, err)
	}
	if _, err := tx.Exec(`UPDATE findings SET evidence_version=$2 WHERE id=$1`, findingID, version); err != nil {
		return nil, fmt.Errorf("bind evidence: advance finding version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("bind evidence: commit: %w", err)
	}
	return binding, nil
}

func scanEvidenceSnapshot(sc interface{ Scan(...any) error }) (*EvidenceSnapshot, error) {
	s := &EvidenceSnapshot{}
	if err := sc.Scan(&s.ID, &s.FindingID, &s.ExchangeID, &s.Request, &s.Response,
		&s.RequestSHA256, &s.ResponseSHA256, &s.CreatedAt, &s.CapturedAt); err != nil {
		return nil, err
	}
	return s, VerifyEvidenceSnapshot(s)
}

const evidenceSnapshotColumns = `id, finding_id, exchange_id, request, response, request_sha256, response_sha256, created_at, COALESCE(captured_at, 'epoch'::timestamptz)`

// GetEvidenceSnapshot verifies and returns a snapshot without reading traffic.
func (d *DB) GetEvidenceSnapshot(id int64) (*EvidenceSnapshot, error) {
	s, err := scanEvidenceSnapshot(d.QueryRow(`SELECT `+evidenceSnapshotColumns+` FROM evidence_snapshots WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return s, err
}

func (d *DB) listEvidenceBindings(where string, arg int64) ([]*EvidenceBinding, error) {
	rows, err := d.Query(`SELECT b.finding_id, b.node_id, b.version, b.snapshot_id, b.role, b.notes, b.sort_order, b.created_at,
		s.id, s.finding_id, s.exchange_id, s.request, s.response, s.request_sha256, s.response_sha256, s.created_at,
		COALESCE(s.captured_at, 'epoch'::timestamptz), COALESCE(r.outcome, '')
		FROM finding_evidence_bindings b
		JOIN evidence_snapshots s ON s.id=b.snapshot_id
		LEFT JOIN finding_retests r ON r.finding_id=b.finding_id AND r.binding_version=b.version
		WHERE `+where+` ORDER BY b.sort_order, b.version, b.snapshot_id`, arg)
	if err != nil {
		return nil, fmt.Errorf("list evidence bindings: %w", err)
	}
	defer rows.Close()
	out := []*EvidenceBinding{}
	for rows.Next() {
		b := &EvidenceBinding{Snapshot: &EvidenceSnapshot{}}
		s := b.Snapshot
		if err := rows.Scan(&b.FindingID, &b.NodeID, &b.Version, &b.SnapshotID, &b.Role, &b.Notes, &b.SortOrder, &b.CreatedAt,
			&s.ID, &s.FindingID, &s.ExchangeID, &s.Request, &s.Response, &s.RequestSHA256, &s.ResponseSHA256, &s.CreatedAt, &s.CapturedAt, &b.Outcome); err != nil {
			return nil, fmt.Errorf("list evidence bindings: scan: %w", err)
		}
		if err := VerifyEvidenceSnapshot(s); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (d *DB) ListFindingEvidenceBindings(nodeID int64) ([]*EvidenceBinding, error) {
	return d.listEvidenceBindings(`b.node_id=$1`, nodeID)
}

// ListEvidenceBindingsByFindingID remains usable after task deletion clears the
// finding's node_id, matching the existing standalone-finding retention semantics.
func (d *DB) ListEvidenceBindingsByFindingID(findingID int64) ([]*EvidenceBinding, error) {
	return d.listEvidenceBindings(`b.finding_id=$1`, findingID)
}

const maxEvidenceMaterialBytes = 4 << 20

// cappedBuilder applies one byte budget to metadata, request, and response
// content. It always reports a successful write so fmt.Fprintf cannot bypass the
// cap, and remembers that later material was omitted.
type cappedBuilder struct {
	strings.Builder
	max       int
	truncated bool
}

func (b *cappedBuilder) Write(p []byte) (int, error) {
	original := len(p)
	remaining := b.max - b.Len()
	if remaining <= 0 {
		b.truncated = true
		return original, nil
	}
	if len(p) > remaining {
		p = p[:remaining]
		b.truncated = true
	}
	_, _ = b.Builder.Write(p)
	return original, nil
}

func (b *cappedBuilder) WriteByte(value byte) error {
	_, err := b.Write([]byte{value})
	return err
}

// IsTextEvidencePayload reports whether bytes are safe to inline in JSON, AI
// prompts, and XML-based DOCX output. Valid UTF-8 alone is insufficient: control
// bytes such as NUL are valid UTF-8 but not legal XML 1.0 characters.
func IsTextEvidencePayload(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	for _, r := range string(data) {
		if r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		if r < 0x20 || (r >= 0xD800 && r <= 0xDFFF) || r > 0x10FFFF {
			return false
		}
	}
	return true
}

func appendEvidencePayload(b *cappedBuilder, data []byte) {
	if b.Len() >= b.max {
		b.truncated = true
		return
	}
	if IsTextEvidencePayload(data) {
		b.Write(data)
		return
	}
	const (
		prefix = "[base64] "
		marker = "[truncated]"
	)
	encoded := base64.StdEncoding.EncodeToString(data)
	remaining := b.max - b.Len()
	if len(prefix)+len(encoded) <= remaining {
		b.Write([]byte(prefix))
		b.Write([]byte(encoded))
		return
	}
	// Base64 is only useful in complete quanta. Leave the output decodable and
	// explicitly identify the fragment as truncated.
	usable := remaining - len(prefix) - len(marker)
	usable -= usable % 4
	if usable < 4 {
		b.Write([]byte("[binary payload omitted: material budget exhausted]"))
		return
	}
	b.Write([]byte(prefix))
	b.Write([]byte(encoded[:usable]))
	b.Write([]byte(marker))
	b.truncated = true
}

func finishEvidenceMaterial(b *cappedBuilder) string {
	out := b.String()
	if !b.truncated {
		return out
	}
	const marker = "\n[evidence material truncated at 4 MiB]\n"
	if len(out) > maxEvidenceMaterialBytes-len(marker) {
		out = out[:maxEvidenceMaterialBytes-len(marker)]
		for !utf8.ValidString(out) && len(out) > 0 {
			out = out[:len(out)-1]
		}
	}
	return out + marker
}

// EvidenceSourceMaterial renders verified, ordered evidence for both AI and DOCX.
// Existing reproduction steps remain authoritative; this is additive source material.
func EvidenceSourceMaterial(bindings []*EvidenceBinding) (string, error) {
	ordered := append([]*EvidenceBinding(nil), bindings...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].SortOrder != ordered[j].SortOrder {
			return ordered[i].SortOrder < ordered[j].SortOrder
		}
		return ordered[i].Version < ordered[j].Version
	})
	b := &cappedBuilder{max: maxEvidenceMaterialBytes}
	for _, binding := range ordered {
		if b.Len() >= b.max {
			b.truncated = true
			break
		}
		if err := VerifyEvidenceSnapshot(binding.Snapshot); err != nil {
			return "", err
		}
		fmt.Fprintf(b, "\n=== Evidence version %d | role: %s | exchange: %s ===\n", binding.Version, binding.Role, binding.Snapshot.ExchangeID)
		if binding.Notes != "" {
			fmt.Fprintf(b, "Notes: %s\n", binding.Notes)
		}
		if binding.Outcome != "" {
			fmt.Fprintf(b, "Retest outcome: %s\n", binding.Outcome)
		}
		fmt.Fprintf(b, "Request SHA256: %s\n[request]\n", binding.Snapshot.RequestSHA256)
		appendEvidencePayload(b, binding.Snapshot.Request)
		fmt.Fprintf(b, "\nResponse SHA256: %s\n[response]\n", binding.Snapshot.ResponseSHA256)
		appendEvidencePayload(b, binding.Snapshot.Response)
		b.WriteByte('\n')
	}
	return finishEvidenceMaterial(b), nil
}

func (d *DB) FindingEvidenceSourceMaterial(nodeID int64) (string, int64, error) {
	bindings, err := d.ListFindingEvidenceBindings(nodeID)
	if err != nil {
		return "", 0, err
	}
	material, err := EvidenceSourceMaterial(bindings)
	if err != nil {
		return "", 0, err
	}
	var version int64
	for _, binding := range bindings {
		if binding.Version > version {
			version = binding.Version
		}
	}
	return material, version, nil
}

// FindingEvidenceVersionState returns the evidence, report, and enrichment
// counters, including after task deletion through immutable binding history.
func (d *DB) FindingEvidenceVersionState(nodeID int64) (evidenceVersion, reportVersion, enrichmentVersion int64, err error) {
	err = d.QueryRow(`SELECT evidence_version, report_evidence_version, enrichment_evidence_version FROM findings
		WHERE id=COALESCE((SELECT id FROM findings WHERE node_id=$1 ORDER BY id DESC LIMIT 1),
			(SELECT finding_id FROM finding_evidence_bindings WHERE node_id=$1 ORDER BY version DESC LIMIT 1))`, nodeID).
		Scan(&evidenceVersion, &reportVersion, &enrichmentVersion)
	if err == sql.ErrNoRows {
		return 0, 0, 0, nil
	}
	return evidenceVersion, reportVersion, enrichmentVersion, err
}

// FindingEvidenceVersions returns both counters, including after task deletion by
// resolving the original node id through its immutable binding history.
func (d *DB) FindingEvidenceVersions(nodeID int64) (evidenceVersion, reportVersion int64, err error) {
	evidenceVersion, reportVersion, _, err = d.FindingEvidenceVersionState(nodeID)
	return evidenceVersion, reportVersion, err
}

// CheckFindingReportFresh permits a first report (report version zero), but rejects
// regeneration or download once newer evidence has invalidated a consumed version.
func (d *DB) CheckFindingReportFresh(nodeID int64) error {
	evidenceVersion, reportVersion, err := d.FindingEvidenceVersions(nodeID)
	if err != nil {
		return fmt.Errorf("check report evidence: %w", err)
	}
	if reportVersion > 0 && reportVersion != evidenceVersion {
		return fmt.Errorf("%w: finding node %d has evidence version %d, report used %d; regenerate finding analysis first",
			ErrStaleEvidenceReport, nodeID, evidenceVersion, reportVersion)
	}
	return nil
}

// MarkFindingReportEvidenceVersion stamps only the exact version supplied by the
// report input. A bind during generation makes this fail instead of mislabeling it.
func (d *DB) MarkFindingReportEvidenceVersion(nodeID, version int64) error {
	res, err := d.Exec(`UPDATE findings SET report_evidence_version=$2
		WHERE node_id=$1 AND evidence_version=$2`, nodeID, version)
	if err != nil {
		return fmt.Errorf("stamp report evidence version: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: finding node %d changed while report was generated", ErrStaleEvidenceReport, nodeID)
	}
	return nil
}

// MarkFindingEnrichmentEvidenceVersion records which evidence the AI narrative
// consumed. It is deliberately separate from report_evidence_version so
// re-running enrichment cannot mark an existing report fresh.
func (d *DB) MarkFindingEnrichmentEvidenceVersion(nodeID, version int64) error {
	res, err := d.Exec(`UPDATE findings SET enrichment_evidence_version=$2
		WHERE node_id=$1 AND evidence_version=$2`, nodeID, version)
	if err != nil {
		return fmt.Errorf("stamp enrichment evidence version: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: finding node %d changed while enrichment ran", ErrStaleEvidenceReport, nodeID)
	}
	return nil
}

// MarkFindingReportEvidenceVersions stamps all report findings in one
// transaction. A concurrent evidence change rolls the whole report back
// instead of leaving some findings at the new version and others at the old.
func (d *DB) MarkFindingReportEvidenceVersions(versions map[int64]int64) error {
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin report evidence stamp: %w", err)
	}
	defer tx.Rollback()
	nodeIDs := make([]int64, 0, len(versions))
	for nodeID := range versions {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Slice(nodeIDs, func(i, j int) bool { return nodeIDs[i] < nodeIDs[j] })
	for _, nodeID := range nodeIDs {
		version := versions[nodeID]
		res, err := tx.Exec(`UPDATE findings SET report_evidence_version=$2
			WHERE node_id=$1 AND evidence_version=$2`, nodeID, version)
		if err != nil {
			return fmt.Errorf("stamp report evidence for node %d: %w", nodeID, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%w: finding node %d changed while report was generated", ErrStaleEvidenceReport, nodeID)
		}
	}
	return tx.Commit()
}

// comparableRequest normalizes transport formatting but preserves the
// authentication context. Method, target, host, body, credential values, and
// content type must match so a different principal cannot make a finding look
// remediated. Volatile non-credential headers are ignored.
type requestShape struct {
	method      string
	target      string
	host        string
	body        string
	auth        string
	cookie      string
	contentType string
}

func canonicalAuthorization(value string) string {
	value = strings.TrimSpace(value)
	scheme, credential, found := strings.Cut(value, " ")
	if !found {
		return strings.ToLower(value)
	}
	return strings.ToLower(strings.TrimSpace(scheme)) + " " + strings.TrimSpace(credential)
}

func canonicalCookies(value string) string {
	parts := strings.Split(value, ";")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	sort.Strings(out)
	return strings.Join(out, "; ")
}

func parseRequestShape(raw []byte) (requestShape, bool) {
	normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
	head, body, found := strings.Cut(normalized, "\n\n")
	if !found {
		head, body = normalized, ""
	}
	first, headerLines, _ := strings.Cut(head, "\n")
	fields := strings.Fields(first)
	if len(fields) != 3 || !strings.HasPrefix(fields[2], "HTTP/") || fields[0] == "" || fields[1] == "" {
		return requestShape{}, false
	}
	shape := requestShape{method: strings.ToUpper(fields[0]), target: fields[1], body: body}
	for _, line := range strings.Split(headerLines, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch {
		case strings.EqualFold(strings.TrimSpace(key), "Host"):
			shape.host = strings.ToLower(strings.TrimSpace(value))
		case strings.EqualFold(strings.TrimSpace(key), "Authorization"):
			shape.auth = canonicalAuthorization(value)
		case strings.EqualFold(strings.TrimSpace(key), "Cookie"):
			shape.cookie = canonicalCookies(value)
		case strings.EqualFold(strings.TrimSpace(key), "Content-Type"):
			shape.contentType = strings.ToLower(strings.TrimSpace(strings.SplitN(value, ";", 2)[0]))
		}
	}
	return shape, true
}

func comparableRequest(a, b []byte) bool {
	left, lok := parseRequestShape(a)
	right, rok := parseRequestShape(b)
	return lok && rok && left == right
}

type responseShape struct {
	status string
	body   string
}

func parseResponseShape(raw []byte) (responseShape, bool) {
	normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
	head, body, found := strings.Cut(normalized, "\n\n")
	if !found {
		head, body = normalized, ""
	}
	first, _, _ := strings.Cut(head, "\n")
	fields := strings.Fields(first)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") || fields[1] == "" {
		return responseShape{}, false
	}
	return responseShape{status: fields[1], body: body}, true
}

// remediationResponseChanged ignores volatile headers such as Date and
// Set-Cookie. A vulnerable response whose body is unchanged is not evidence of
// remediation merely because the server emitted a new header value.
func remediationResponseChanged(a, b []byte) bool {
	left, lok := parseResponseShape(a)
	right, rok := parseResponseShape(b)
	if lok && rok {
		return left.status != right.status || left.body != right.body
	}
	return !bytes.Equal(a, b)
}

// RecordFindingRetest requires a verification binding created by
// BindFindingEvidence. Only a fixed result with comparable evidence changes triage.
func (d *DB) RecordFindingRetest(nodeID, bindingVersion int64, outcome string) (*FindingRetest, error) {
	if outcome != "reproduced" && outcome != "fixed" && outcome != "inconclusive" {
		return nil, fmt.Errorf("record retest: invalid outcome %q", outcome)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, fmt.Errorf("record retest: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	var findingID int64
	var role, exchangeID string
	var snapshotID int64
	if err := tx.QueryRow(`SELECT finding_id, role, snapshot_id FROM finding_evidence_bindings
		WHERE node_id=$1 AND version=$2 FOR UPDATE`, nodeID, bindingVersion).Scan(&findingID, &role, &snapshotID); err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrEvidenceBindingNotFound
		}
		return nil, fmt.Errorf("record retest: load verification binding: %w", err)
	}
	if role != EvidenceRoleVerification {
		return nil, fmt.Errorf("record retest: binding %d has role %s, not verification", bindingVersion, role)
	}
	verification, err := scanEvidenceSnapshot(tx.QueryRow(`SELECT `+evidenceSnapshotColumns+` FROM evidence_snapshots WHERE id=$1`, snapshotID))
	if err != nil {
		return nil, fmt.Errorf("record retest: verify verification snapshot: %w", err)
	}
	exchangeID = verification.ExchangeID
	comparable := false
	rows, err := tx.Query(`SELECT s.id, s.finding_id, s.exchange_id, s.request, s.response, s.request_sha256, s.response_sha256, s.created_at,
			COALESCE(s.captured_at, 'epoch'::timestamptz)
		FROM finding_evidence_bindings b JOIN evidence_snapshots s ON s.id=b.snapshot_id
		WHERE b.finding_id=$1 AND b.role IN ('baseline','proof') ORDER BY b.version`, findingID)
	if err != nil {
		return nil, fmt.Errorf("record retest: load comparison evidence: %w", err)
	}
	for rows.Next() {
		baseline, err := scanEvidenceSnapshot(rows)
		if err != nil {
			return nil, fmt.Errorf("record retest: verify comparison snapshot: %w", err)
		}
		if len(baseline.Response) > 0 && len(verification.Response) > 0 &&
			baseline.ExchangeID != verification.ExchangeID &&
			remediationResponseChanged(baseline.Response, verification.Response) &&
			comparableRequest(baseline.Request, verification.Request) {
			comparable = true
		}
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("record retest: close comparison rows: %w", err)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("record retest: comparison rows: %w", err)
	}
	if outcome == "fixed" && !comparable {
		return nil, fmt.Errorf("%w: finding node %d, verification version %d, exchange %s", ErrComparableEvidence, nodeID, bindingVersion, exchangeID)
	}
	retest := &FindingRetest{FindingID: findingID, NodeID: nodeID, BindingVersion: bindingVersion,
		Outcome: outcome, Comparable: comparable, AutoTriaged: outcome == "fixed"}
	if err := tx.QueryRow(`INSERT INTO finding_retests(finding_id, node_id, binding_version, outcome, comparable)
		VALUES ($1,$2,$3,$4,$5) RETURNING id, created_at`, findingID, nodeID, bindingVersion, outcome, comparable).
		Scan(&retest.ID, &retest.CreatedAt); err != nil {
		return nil, fmt.Errorf("record retest: insert outcome: %w", err)
	}
	if outcome == "fixed" {
		if _, err := tx.Exec(`INSERT INTO finding_enrichment(node_id, status, source, updated_at)
			VALUES ($1,'fixed','manual',now()) ON CONFLICT(node_id) DO UPDATE SET status='fixed', source='manual', updated_at=now()`, nodeID); err != nil {
			return nil, fmt.Errorf("record retest: auto-triage fixed: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("record retest: commit: %w", err)
	}
	return retest, nil
}

// RecordFindingRetestExchange validates a fresh verification capture before it
// becomes a versioned evidence binding. A rejected fixed attempt is preserved
// as an unversioned immutable snapshot for audit, but does not advance
// evidence_version or stale existing reports.
func (d *DB) RecordFindingRetestExchange(nodeID int64, exchangeID, notes string, sortOrder int, outcome string, request, response []byte, capturedAt time.Time) (*FindingRetest, *EvidenceBinding, error) {
	if outcome != "reproduced" && outcome != "fixed" && outcome != "inconclusive" {
		return nil, nil, fmt.Errorf("record retest: invalid outcome %q", outcome)
	}
	if nodeID <= 0 || strings.TrimSpace(exchangeID) == "" {
		return nil, nil, fmt.Errorf("record retest: finding node and exchange id are required")
	}
	if len(request) == 0 || len(response) == 0 {
		return nil, nil, fmt.Errorf("record retest: request and response captures are required")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, nil, fmt.Errorf("record retest: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var findingID, currentVersion int64
	if err := tx.QueryRow(`SELECT id, COALESCE(evidence_version,0) FROM findings
		WHERE node_id=$1 ORDER BY id DESC LIMIT 1 FOR UPDATE`, nodeID).Scan(&findingID, &currentVersion); err != nil {
		return nil, nil, fmt.Errorf("record retest: finding %d: %w", nodeID, err)
	}
	var reused int
	if err := tx.QueryRow(`SELECT 1 FROM finding_evidence_bindings b
		JOIN evidence_snapshots s ON s.id=b.snapshot_id
		WHERE b.finding_id=$1 AND b.role=$2 AND s.exchange_id=$3 LIMIT 1`,
		findingID, EvidenceRoleVerification, strings.TrimSpace(exchangeID)).Scan(&reused); err == nil {
		return nil, nil, ErrVerificationReused
	} else if err != sql.ErrNoRows {
		return nil, nil, fmt.Errorf("record retest: check verification reuse: %w", err)
	}

	rows, err := tx.Query(`SELECT s.id, s.finding_id, s.exchange_id, s.request, s.response, s.request_sha256, s.response_sha256, s.created_at,
			COALESCE(s.captured_at, 'epoch'::timestamptz)
		FROM finding_evidence_bindings b JOIN evidence_snapshots s ON s.id=b.snapshot_id
		WHERE b.finding_id=$1 AND b.role IN ('baseline','proof') ORDER BY b.version`, findingID)
	if err != nil {
		return nil, nil, fmt.Errorf("record retest: load comparison evidence: %w", err)
	}
	comparable := false
	fresh := false
	for rows.Next() {
		baseline, err := scanEvidenceSnapshot(rows)
		if err != nil {
			rows.Close()
			return nil, nil, fmt.Errorf("record retest: verify comparison snapshot: %w", err)
		}
		if len(baseline.Response) == 0 || len(response) == 0 ||
			baseline.ExchangeID == strings.TrimSpace(exchangeID) ||
			!comparableRequest(baseline.Request, request) {
			continue
		}
		if !remediationResponseChanged(baseline.Response, response) {
			continue
		}
		comparable = true
		// A capture without traffic metadata is accepted for compatibility
		// with imported evidence. When capture time is available it must
		// post-date the baseline capture (or, for legacy rows, the baseline
		// binding) so an old pre-remediation capture cannot prove a fix.
		if capturedAt.IsZero() {
			fresh = true
			continue
		}
		cutoff := baseline.CapturedAt
		if cutoff.IsZero() || cutoff.Unix() == 0 {
			cutoff = baseline.CreatedAt
		}
		if capturedAt.After(cutoff) {
			fresh = true
		}
	}
	if err := rows.Close(); err != nil {
		return nil, nil, fmt.Errorf("record retest: close comparison rows: %w", err)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("record retest: comparison rows: %w", err)
	}

	version := currentVersion + 1
	snapshot, err := insertEvidenceSnapshot(tx, findingID, exchangeID, request, response, capturedAt)
	if err != nil {
		return nil, nil, fmt.Errorf("record retest: insert verification snapshot: %w", err)
	}
	binding := &EvidenceBinding{FindingID: findingID, NodeID: nodeID, Version: version,
		SnapshotID: snapshot.ID, Role: EvidenceRoleVerification, Notes: notes, SortOrder: sortOrder, Snapshot: snapshot}
	reject := func(cause error) (*FindingRetest, *EvidenceBinding, error) {
		// Preserve the rejected capture without a binding/version so reports
		// remain anchored to the last accepted evidence set.
		binding.Version = 0
		if err := tx.Commit(); err != nil {
			return nil, nil, fmt.Errorf("record retest: preserve rejected snapshot: %w", err)
		}
		return nil, binding, cause
	}
	if outcome == "fixed" && !comparable {
		return reject(fmt.Errorf("%w: finding node %d, exchange %s", ErrComparableEvidence, nodeID, exchangeID))
	}
	if outcome == "fixed" && !fresh {
		return reject(fmt.Errorf("%w: finding node %d, exchange %s", ErrVerificationNotFresh, nodeID, exchangeID))
	}
	if err := tx.QueryRow(`INSERT INTO finding_evidence_bindings
		(finding_id, node_id, version, snapshot_id, role, notes, sort_order)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING created_at`, findingID, nodeID, version,
		snapshot.ID, EvidenceRoleVerification, notes, sortOrder).Scan(&binding.CreatedAt); err != nil {
		return nil, nil, fmt.Errorf("record retest: insert version %d: %w", version, err)
	}
	if _, err := tx.Exec(`UPDATE findings SET evidence_version=$2 WHERE id=$1`, findingID, version); err != nil {
		return nil, nil, fmt.Errorf("record retest: advance finding version: %w", err)
	}
	retest := &FindingRetest{FindingID: findingID, NodeID: nodeID, BindingVersion: version,
		Outcome: outcome, Comparable: comparable, AutoTriaged: outcome == "fixed"}
	if err := tx.QueryRow(`INSERT INTO finding_retests(finding_id, node_id, binding_version, outcome, comparable)
		VALUES ($1,$2,$3,$4,$5) RETURNING id, created_at`, findingID, nodeID, version, outcome, comparable).
		Scan(&retest.ID, &retest.CreatedAt); err != nil {
		return nil, nil, fmt.Errorf("record retest: insert outcome: %w", err)
	}
	if outcome == "fixed" {
		if _, err := tx.Exec(`INSERT INTO finding_enrichment(node_id, status, source, updated_at)
			VALUES ($1,'fixed','manual',now()) ON CONFLICT(node_id) DO UPDATE SET status='fixed', source='manual', updated_at=now()`, nodeID); err != nil {
			return nil, nil, fmt.Errorf("record retest: auto-triage fixed: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("record retest: commit: %w", err)
	}
	return retest, binding, nil
}
