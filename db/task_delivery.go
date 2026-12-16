package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"time"
)

const (
	DeliverableUnverified = "unverified"
	DeliverableVerified   = "verified"
	DeliverableRejected   = "rejected"
)

// Deliverable is a worker-declared output file whose hash is verified by an
// operator before it can enter an immutable completion manifest.
type Deliverable struct {
	ID                 int64      `json:"id"`
	TaskID             int64      `json:"task_id"`
	ProducingIntentID  int64      `json:"producing_intent_id"`
	SourcePath         string     `json:"source_path"`
	Size               int64      `json:"size"`
	SHA256             string     `json:"sha256"`
	DeclaredBy         string     `json:"declared_by"`
	DeclaredAt         time.Time  `json:"declared_at"`
	VerificationStatus string     `json:"verification_status"`
	VerifiedSHA256     string     `json:"verified_sha256,omitempty"`
	VerifiedBy         string     `json:"verified_by,omitempty"`
	VerifiedAt         *time.Time `json:"verified_at,omitempty"`
	// Immutable snapshot metadata captured when the declaration was made. Empty
	// / zero / nil when the declaration was created without a snapshot.
	SnapshotStoredPath string     `json:"snapshot_stored_path,omitempty"`
	SnapshotSize       int64      `json:"snapshot_size,omitempty"`
	SnapshotSHA256     string     `json:"snapshot_sha256,omitempty"`
	SnapshotCreatedAt  *time.Time `json:"snapshot_created_at,omitempty"`
}

// CompletionFile is one per-file row of an immutable completion manifest.
type CompletionFile struct {
	ID                 int64  `json:"id,omitempty"`
	CompletionID       string `json:"completion_id,omitempty"`
	SourcePath         string `json:"source_path"`
	StoredPath         string `json:"stored_path"`
	Size               int64  `json:"size"`
	SHA256             string `json:"sha256"`
	ProducingIntentID  int64  `json:"producing_intent_id"`
	VerificationStatus string `json:"verification_status"`
}

// TaskCompletion is an immutable task completion header plus its file rows.
type TaskCompletion struct {
	ID        string           `json:"id"`
	TaskID    int64            `json:"task_id"`
	Result    string           `json:"result"`
	CreatedBy string           `json:"created_by,omitempty"`
	CreatedAt time.Time        `json:"created_at"`
	Files     []CompletionFile `json:"files"`
}

// ListDeliverables returns every deliverable declared for a task in
// declaration order (oldest first). It is used by completion finalization to
// build the immutable manifest from the declared set.
func (d *DB) ListDeliverables(taskID int64) ([]*Deliverable, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("task id is required")
	}
	rows, err := d.Query(`SELECT `+deliverableCols+`
FROM task_deliverables WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Deliverable{}
	for rows.Next() {
		dl, err := scanDeliverable(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, dl)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

const deliverableCols = `id, task_id, producing_intent_id, source_path, size, sha256,
 COALESCE(declared_by,''), declared_at, verification_status,
 COALESCE(verified_sha256,''), COALESCE(verified_by,''), verified_at,
 COALESCE(snapshot_stored_path,''), COALESCE(snapshot_size,0),
 COALESCE(snapshot_sha256,''), snapshot_created_at`

func scanDeliverable(sc interface{ Scan(...any) error }) (*Deliverable, error) {
	var (
		dl              Deliverable
		verifiedAt      sql.NullTime
		snapshotCreated sql.NullTime
	)
	if err := sc.Scan(&dl.ID, &dl.TaskID, &dl.ProducingIntentID, &dl.SourcePath, &dl.Size, &dl.SHA256,
		&dl.DeclaredBy, &dl.DeclaredAt, &dl.VerificationStatus, &dl.VerifiedSHA256, &dl.VerifiedBy, &verifiedAt,
		&dl.SnapshotStoredPath, &dl.SnapshotSize, &dl.SnapshotSHA256, &snapshotCreated); err != nil {
		return nil, err
	}
	if verifiedAt.Valid {
		t := verifiedAt.Time
		dl.VerifiedAt = &t
	}
	if snapshotCreated.Valid {
		t := snapshotCreated.Time
		dl.SnapshotCreatedAt = &t
	}
	return &dl, nil
}

func validateRelativeCleanPath(p string) error {
	if p == "" {
		return fmt.Errorf("path is required")
	}
	if strings.ContainsRune(p, '\x00') {
		return fmt.Errorf("path contains NUL")
	}
	if strings.Contains(p, "\\") {
		return fmt.Errorf("path must use forward slashes: %q", p)
	}
	if path.IsAbs(p) || strings.HasPrefix(p, "/") {
		return fmt.Errorf("path must be relative: %q", p)
	}
	clean := path.Clean(p)
	if clean != p {
		return fmt.Errorf("path must be clean (got %q, want %q)", p, clean)
	}
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("path traversal is not allowed: %q", p)
	}
	return nil
}

func normalizeDeliverableSHA(sha string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(sha))
	if len(s) != 64 {
		return "", fmt.Errorf("invalid sha256 %q", sha)
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return "", fmt.Errorf("invalid sha256 %q", sha)
		}
	}
	return s, nil
}

// DeclareDeliverable records a worker's output file declaration bound to the
// task and the producing intent. The source path must be a clean relative path
// inside the workspace. Compatibility wrapper for declarations without snapshot
// metadata.
func (d *DB) DeclareDeliverable(taskID, producingIntentID int64, sourcePath, declaredBy string, size int64, sha256 string) (*Deliverable, error) {
	return d.DeclareDeliverableWithSnapshot(taskID, producingIntentID, sourcePath, declaredBy, size, sha256, "", 0, "")
}

// DeclareDeliverableWithSnapshot records a worker's output declaration together
// with the immutable snapshot metadata captured for it. Snapshot metadata is
// optional when all three snapshot arguments are empty/zero; when present, the
// snapshot size and sha256 must exactly match the declared size and sha256.
func (d *DB) DeclareDeliverableWithSnapshot(taskID, producingIntentID int64, sourcePath, declaredBy string, size int64, sha256, snapshotStoredPath string, snapshotSize int64, snapshotSHA256 string) (*Deliverable, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("task id is required")
	}
	if producingIntentID <= 0 {
		return nil, fmt.Errorf("producing intent id is required")
	}
	if err := validateRelativeCleanPath(sourcePath); err != nil {
		return nil, err
	}
	declaredBy = strings.TrimSpace(declaredBy)
	if declaredBy == "" {
		return nil, fmt.Errorf("declared_by identity is required")
	}
	if size < 0 {
		return nil, fmt.Errorf("deliverable size must be >= 0")
	}
	normalizedSHA, err := normalizeDeliverableSHA(sha256)
	if err != nil {
		return nil, err
	}

	hasSnapshot := strings.TrimSpace(snapshotStoredPath) != "" || strings.TrimSpace(snapshotSHA256) != "" || snapshotSize != 0
	var normalizedSnapshotSHA string
	if hasSnapshot {
		if strings.TrimSpace(snapshotStoredPath) == "" {
			return nil, fmt.Errorf("snapshot stored path is required when snapshot metadata is present")
		}
		if err := validateRelativeCleanPath(snapshotStoredPath); err != nil {
			return nil, fmt.Errorf("snapshot stored path: %w", err)
		}
		if snapshotSize < 0 {
			return nil, fmt.Errorf("snapshot size must be >= 0")
		}
		if snapshotSize != size {
			return nil, fmt.Errorf("snapshot size %d does not match declared size %d", snapshotSize, size)
		}
		normalizedSnapshotSHA, err = normalizeDeliverableSHA(snapshotSHA256)
		if err != nil {
			return nil, fmt.Errorf("snapshot sha256: %w", err)
		}
		if normalizedSnapshotSHA != normalizedSHA {
			return nil, fmt.Errorf("snapshot sha256 %s does not match declared sha256 %s", normalizedSnapshotSHA, normalizedSHA)
		}
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	expID, completionID, err := lockTaskForMutation(tx, taskID)
	if err != nil {
		return nil, err
	}
	if completionID != "" {
		return nil, fmt.Errorf("task %d already has a completion manifest", taskID)
	}
	var kind string
	err = tx.QueryRow(`SELECT kind FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, producingIntentID, expID).Scan(&kind)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("producing intent %d does not belong to task %d", producingIntentID, taskID)
	}
	if err != nil {
		return nil, err
	}
	if kind != KindIntent {
		return nil, fmt.Errorf("producing intent %d is a %q node, not an intent", producingIntentID, kind)
	}
	var existingID int64
	err = tx.QueryRow(`SELECT id FROM task_deliverables
WHERE task_id=$1 AND producing_intent_id=$2 AND source_path=$3`,
		taskID, producingIntentID, sourcePath).Scan(&existingID)
	if err == nil {
		return nil, fmt.Errorf("deliverable %s is already declared by intent %d (id=%d)", sourcePath, producingIntentID, existingID)
	}
	if err != sql.ErrNoRows {
		return nil, err
	}

	var (
		snapStoredArg any
		snapSizeArg   any
		snapSHAArg    any
	)
	if hasSnapshot {
		snapStoredArg = snapshotStoredPath
		snapSizeArg = snapshotSize
		snapSHAArg = normalizedSnapshotSHA
	}
	dl, err := scanDeliverable(tx.QueryRow(`INSERT INTO task_deliverables
(task_id, producing_intent_id, source_path, size, sha256, declared_by,
 snapshot_stored_path, snapshot_size, snapshot_sha256, snapshot_created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9, CASE WHEN $10 THEN now() ELSE NULL END)
RETURNING `+deliverableCols,
		taskID, producingIntentID, sourcePath, size, normalizedSHA, declaredBy,
		snapStoredArg, snapSizeArg, snapSHAArg, hasSnapshot))
	if err != nil {
		return nil, fmt.Errorf("declare deliverable: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return dl, nil
}

// DeleteDeliverable removes a declared deliverable before the task has an
// immutable completion manifest. Returns false when no matching declaration
// exists. Deletions after completion are rejected.
func (d *DB) DeleteDeliverable(taskID, id int64) (bool, error) {
	if taskID <= 0 {
		return false, fmt.Errorf("task id is required")
	}
	if id <= 0 {
		return false, fmt.Errorf("deliverable id is required")
	}
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	_, completionID, err := lockTaskForMutation(tx, taskID)
	if err != nil {
		return false, err
	}
	if completionID != "" {
		return false, fmt.Errorf("task %d already has a completion manifest", taskID)
	}
	res, err := tx.Exec(`DELETE FROM task_deliverables WHERE id=$1 AND task_id=$2`, id, taskID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n == 1, nil
}

// VerifyDeliverable records an operator's verification of a declared
// deliverable. It only marks the row verified when expectedSHA equals the
// declared hash; the declaring producer may not verify their own deliverable.
// A mismatch returns (false, nil) and records the rejected attempt.
func (d *DB) VerifyDeliverable(taskID, id int64, verifier, expectedSHA string) (bool, error) {
	verifier = strings.TrimSpace(verifier)
	if verifier == "" {
		return false, fmt.Errorf("verifier identity is required")
	}
	expected, err := normalizeDeliverableSHA(expectedSHA)
	if err != nil {
		return false, err
	}
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	_, completionID, err := lockTaskForMutation(tx, taskID)
	if err != nil {
		return false, err
	}
	if completionID != "" {
		return false, fmt.Errorf("task %d already has a completion manifest", taskID)
	}
	dl, err := scanDeliverable(tx.QueryRow(`SELECT `+deliverableCols+`
FROM task_deliverables WHERE id=$1 AND task_id=$2 FOR UPDATE`, id, taskID))
	if err == sql.ErrNoRows {
		return false, fmt.Errorf("deliverable %d not found for task %d", id, taskID)
	}
	if err != nil {
		return false, err
	}
	if strings.EqualFold(strings.TrimSpace(dl.DeclaredBy), verifier) {
		return false, fmt.Errorf("producer %q cannot verify their own deliverable declaration", verifier)
	}
	if expected == dl.SHA256 {
		if _, err := tx.Exec(`UPDATE task_deliverables
SET verification_status='verified', verified_sha256=$2, verified_by=$3, verified_at=now()
WHERE id=$1`, dl.ID, dl.SHA256, verifier); err != nil {
			return false, err
		}
		if err := tx.Commit(); err != nil {
			return false, err
		}
		return true, nil
	}
	if _, err := tx.Exec(`UPDATE task_deliverables
SET verification_status='rejected', verified_sha256=$2, verified_by=$3, verified_at=now()
WHERE id=$1`, dl.ID, expected, verifier); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return false, nil
}

func newCompletionID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate completion id: %w", err)
	}
	return "cmp-" + hex.EncodeToString(buf[:]), nil
}

// CreateCompletionManifest persists the immutable completion header and per-file
// rows, and stamps tasks.completion_id/completion_result. It rejects an existing
// completion, any failed conclusion/deliverable gate, invalid paths, and any
// verified deliverable whose manifest hash no longer matches the declared hash.
func (d *DB) CreateCompletionManifest(taskID int64, files []CompletionFile) (string, error) {
	if taskID <= 0 {
		return "", fmt.Errorf("task id is required")
	}
	tx, err := d.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	expID, completionID, err := lockTaskForMutation(tx, taskID)
	if err != nil {
		return "", err
	}
	if completionID != "" {
		return "", fmt.Errorf("task %d already has a completion manifest %s", taskID, completionID)
	}
	var existing string
	err = tx.QueryRow(`SELECT id FROM task_completions WHERE task_id=$1`, taskID).Scan(&existing)
	if err == nil {
		return "", fmt.Errorf("task %d already has a completion manifest %s", taskID, existing)
	}
	if err != sql.ErrNoRows {
		return "", err
	}
	ok, reason, err := canFinalizeTaskQ(tx, taskID)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("task completion gate failed: %s", reason)
	}
	complete, result, _, err := goalCompletionStatusQ(tx, taskID)
	if err != nil {
		return "", err
	}
	if !complete || result == "" {
		return "", fmt.Errorf("task completion gate failed: goal conclusions incomplete")
	}

	type manifestKey struct {
		ProducingIntentID int64
		SourcePath        string
	}
	// Load deliverables and index by (producing intent, source path).
	type deliverableInfo struct {
		ID                 int64
		ProducingIntentID  int64
		SourcePath         string
		Size               int64
		SHA256             string
		Status             string
		Verified           string
		SnapshotStoredPath string
		SnapshotSize       int64
		SnapshotSHA256     string
	}
	rows, err := tx.Query(`SELECT id, producing_intent_id, source_path, size, sha256,
       verification_status, COALESCE(verified_sha256,''),
       COALESCE(snapshot_stored_path,''), COALESCE(snapshot_size,0), COALESCE(snapshot_sha256,'')
FROM task_deliverables WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return "", err
	}
	var deliverables []deliverableInfo
	for rows.Next() {
		var dl deliverableInfo
		if err := rows.Scan(&dl.ID, &dl.ProducingIntentID, &dl.SourcePath, &dl.Size, &dl.SHA256,
			&dl.Status, &dl.Verified, &dl.SnapshotStoredPath, &dl.SnapshotSize, &dl.SnapshotSHA256); err != nil {
			rows.Close()
			return "", err
		}
		deliverables = append(deliverables, dl)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return "", err
	}
	rows.Close()
	deliverablesByKey := map[manifestKey]*deliverableInfo{}
	deliverablesBySource := map[string][]*deliverableInfo{}
	for i := range deliverables {
		dl := &deliverables[i]
		deliverablesByKey[manifestKey{dl.ProducingIntentID, dl.SourcePath}] = dl
		deliverablesBySource[dl.SourcePath] = append(deliverablesBySource[dl.SourcePath], dl)
	}

	type validatedFile struct {
		SourcePath         string
		StoredPath         string
		Size               int64
		SHA256             string
		ProducingIntentID  int64
		VerificationStatus string
	}
	validated := make([]validatedFile, 0, len(files))
	manifestFiles := map[manifestKey]CompletionFile{}
	for _, f := range files {
		if err := validateRelativeCleanPath(f.SourcePath); err != nil {
			return "", fmt.Errorf("manifest source path: %w", err)
		}
		var dl *deliverableInfo
		if f.ProducingIntentID > 0 {
			dl = deliverablesByKey[manifestKey{f.ProducingIntentID, f.SourcePath}]
		} else if cands := deliverablesBySource[f.SourcePath]; len(cands) == 1 {
			dl = cands[0]
			f.ProducingIntentID = dl.ProducingIntentID
		} else if len(cands) > 1 {
			return "", fmt.Errorf("manifest file %s requires producing_intent_id when multiple intents declared the same path", f.SourcePath)
		}
		// When the caller omitted snapshot metadata, fall back to the immutable
		// snapshot captured with the declaration when one is available.
		origStored := f.StoredPath
		origSHA := strings.TrimSpace(f.SHA256)
		if dl != nil {
			if f.StoredPath == "" && dl.SnapshotStoredPath != "" {
				f.StoredPath = dl.SnapshotStoredPath
			}
			if origSHA == "" && dl.SnapshotSHA256 != "" {
				f.SHA256 = dl.SnapshotSHA256
			}
			if f.Size == 0 && dl.SnapshotSize > 0 && origStored == "" && origSHA == "" {
				f.Size = dl.SnapshotSize
			}
		}
		if err := validateRelativeCleanPath(f.StoredPath); err != nil {
			return "", fmt.Errorf("manifest stored path: %w", err)
		}
		if f.Size < 0 {
			return "", fmt.Errorf("manifest file %s has negative size", f.SourcePath)
		}
		sha, err := normalizeDeliverableSHA(f.SHA256)
		if err != nil {
			return "", fmt.Errorf("manifest file %s: %w", f.SourcePath, err)
		}
		status := strings.ToLower(strings.TrimSpace(f.VerificationStatus))
		if status == "" {
			status = DeliverableUnverified
			if dl != nil {
				status = dl.Status
			}
		}
		switch status {
		case DeliverableUnverified, DeliverableVerified, DeliverableRejected:
		default:
			return "", fmt.Errorf("manifest file %s has invalid verification status %q", f.SourcePath, f.VerificationStatus)
		}
		if f.ProducingIntentID > 0 {
			var kind string
			err := tx.QueryRow(`SELECT kind FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, f.ProducingIntentID, expID).Scan(&kind)
			if err == sql.ErrNoRows {
				return "", fmt.Errorf("manifest file %s producing intent %d does not belong to task %d", f.SourcePath, f.ProducingIntentID, taskID)
			}
			if err != nil {
				return "", err
			}
			if kind != KindIntent {
				return "", fmt.Errorf("manifest file %s producing intent %d is a %q node, not an intent", f.SourcePath, f.ProducingIntentID, kind)
			}
		}
		f.SHA256 = sha
		f.VerificationStatus = status
		key := manifestKey{f.ProducingIntentID, f.SourcePath}
		if existing, dup := manifestFiles[key]; dup {
			if existing.StoredPath == f.StoredPath && existing.Size == f.Size &&
				existing.SHA256 == f.SHA256 && existing.VerificationStatus == f.VerificationStatus {
				continue
			}
			return "", fmt.Errorf("manifest contains conflicting duplicate for producing intent %d source path %s", f.ProducingIntentID, f.SourcePath)
		}
		manifestFiles[key] = f
		validated = append(validated, validatedFile{
			SourcePath: f.SourcePath, StoredPath: f.StoredPath, Size: f.Size, SHA256: sha,
			ProducingIntentID: f.ProducingIntentID, VerificationStatus: status,
		})
	}

	// Any verified deliverable in the task must appear in the manifest with the
	// exact declared hash/size; a changed source hash blocks completion.
	for _, dl := range deliverables {
		if dl.Status != DeliverableVerified {
			continue
		}
		if dl.Verified != dl.SHA256 {
			return "", fmt.Errorf("verified deliverable %d (%s): verified hash no longer matches declared hash", dl.ID, dl.SourcePath)
		}
		f, present := manifestFiles[manifestKey{dl.ProducingIntentID, dl.SourcePath}]
		if !present {
			return "", fmt.Errorf("verified deliverable %d (%s) is missing from the completion manifest", dl.ID, dl.SourcePath)
		}
		if f.SHA256 != dl.SHA256 {
			return "", fmt.Errorf("verified source hash for %s no longer matches declared hash %s (got %s)", dl.SourcePath, dl.SHA256, f.SHA256)
		}
		if f.Size != dl.Size {
			return "", fmt.Errorf("verified source size for %s no longer matches declared size %d (got %d)", dl.SourcePath, dl.Size, f.Size)
		}
	}

	newID, err := newCompletionID()
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(`INSERT INTO task_completions(id, task_id, result)
VALUES ($1,$2,$3)`, newID, taskID, result); err != nil {
		return "", fmt.Errorf("insert completion header: %w", err)
	}
	for _, f := range validated {
		if _, err := tx.Exec(`INSERT INTO task_completion_files
(completion_id, source_path, stored_path, size, sha256, producing_intent_id, verification_status)
VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			newID, f.SourcePath, f.StoredPath, f.Size, f.SHA256, f.ProducingIntentID, f.VerificationStatus); err != nil {
			return "", fmt.Errorf("insert completion file %s: %w", f.SourcePath, err)
		}
	}
	res, err := tx.Exec(`UPDATE tasks SET completion_id=$2, completion_result=$3
WHERE id=$1 AND COALESCE(completion_id,'')=''`, taskID, newID, result)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", fmt.Errorf("task %d completion_id changed concurrently", taskID)
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return newID, nil
}

// GetCompletionManifest reads the immutable completion manifest for a task. It
// returns (nil, nil) when the task has no completion manifest.
func (d *DB) GetCompletionManifest(taskID int64) (*TaskCompletion, error) {
	var (
		tc        TaskCompletion
		createdBy sql.NullString
	)
	err := d.QueryRow(`SELECT id, task_id, result, created_by, created_at
FROM task_completions WHERE task_id=$1`, taskID).Scan(&tc.ID, &tc.TaskID, &tc.Result, &createdBy, &tc.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if createdBy.Valid {
		tc.CreatedBy = createdBy.String
	}
	rows, err := d.Query(`SELECT id, completion_id, source_path, stored_path, size, sha256,
       producing_intent_id, verification_status
FROM task_completion_files WHERE completion_id=$1 ORDER BY id`, tc.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tc.Files = []CompletionFile{}
	for rows.Next() {
		var f CompletionFile
		if err := rows.Scan(&f.ID, &f.CompletionID, &f.SourcePath, &f.StoredPath, &f.Size, &f.SHA256,
			&f.ProducingIntentID, &f.VerificationStatus); err != nil {
			return nil, err
		}
		tc.Files = append(tc.Files, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &tc, nil
}

// GetCompletionManifestByID reads an immutable completion manifest by its text id.
func (d *DB) GetCompletionManifestByID(completionID string) (*TaskCompletion, error) {
	var taskID int64
	err := d.QueryRow(`SELECT task_id FROM task_completions WHERE id=$1`, completionID).Scan(&taskID)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return d.GetCompletionManifest(taskID)
}
