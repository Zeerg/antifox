package traffic

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var snapshotBlobRE = regexp.MustCompile(`^@blob sha256:([0-9a-f]{64}) \(len=([0-9]+)\)$`)

// GetSnapshot returns strict, raw request/response captures for immutable
// evidence binding. Unlike Get, missing files are errors and spilled bodies are
// materialized and hash-checked instead of returned as dangling blob references.
// SnapshotCapturedAt returns the exchange's capture time when the traffic
// index has one. Missing timestamps return the zero time.
func (t *Traffic) SnapshotCapturedAt(id string) (time.Time, error) {
	var ts int64
	if err := t.db.QueryRow(`SELECT COALESCE(ts,0) FROM exchanges WHERE id=?`, id).Scan(&ts); err != nil {
		return time.Time{}, fmt.Errorf("snapshot exchange timestamp: %w", err)
	}
	if ts <= 0 {
		return time.Time{}, nil
	}
	return time.Unix(ts, 0).UTC(), nil
}

func (t *Traffic) GetSnapshot(id string, maxBytes int64) (request, response string, err error) {
	var rel string
	if err := t.db.QueryRow(`SELECT path FROM exchanges WHERE id=?`, id).Scan(&rel); err != nil {
		return "", "", fmt.Errorf("snapshot exchange metadata: %w", err)
	}
	read := func(name string) (string, error) {
		raw, err := os.ReadFile(filepath.Join(t.dir, rel, name))
		if err != nil {
			return "", fmt.Errorf("read snapshot %s: %w", name, err)
		}
		materialized, err := t.materializeSnapshotBody(raw, maxBytes)
		if err != nil {
			return "", fmt.Errorf("materialize snapshot %s: %w", name, err)
		}
		if maxBytes > 0 && int64(len(materialized)) > maxBytes {
			return "", fmt.Errorf("snapshot exceeds %d bytes", maxBytes)
		}
		return string(materialized), nil
	}
	request, err = read("request.http")
	if err != nil {
		return "", "", err
	}
	response, err = read("response.http")
	if err != nil {
		return "", "", err
	}
	return request, response, nil
}

func (t *Traffic) materializeSnapshotBody(raw []byte, maxBytes int64) ([]byte, error) {
	head, body, found := strings.Cut(string(raw), "\n\n")
	if !found || !strings.HasPrefix(body, "@blob ") {
		return raw, nil
	}
	matches := snapshotBlobRE.FindStringSubmatch(body)
	if len(matches) != 3 {
		return nil, fmt.Errorf("malformed blob reference")
	}
	expectedLength, err := strconv.ParseInt(matches[2], 10, 64)
	if err != nil || expectedLength <= 0 {
		return nil, fmt.Errorf("invalid blob length")
	}
	if maxBytes > 0 && expectedLength > maxBytes {
		return nil, fmt.Errorf("blob body exceeds %d bytes", maxBytes)
	}
	content := make([]byte, 0, expectedLength)
	for offset := int64(0); offset < expectedLength; {
		pageLength := min(maxBlobRead, expectedLength-offset)
		page, total, err := t.BlobRange(matches[1], offset, pageLength)
		if err != nil {
			return nil, err
		}
		if total != expectedLength || len(page) == 0 {
			return nil, fmt.Errorf("blob length mismatch: reference %d, stored %d", expectedLength, total)
		}
		content = append(content, page...)
		offset += int64(len(page))
	}
	if int64(len(content)) != expectedLength {
		return nil, fmt.Errorf("blob length mismatch: reference %d, read %d", expectedLength, len(content))
	}
	actualHash := fmt.Sprintf("%x", sha256.Sum256(content))
	if subtle.ConstantTimeCompare([]byte(actualHash), []byte(matches[1])) != 1 {
		return nil, fmt.Errorf("blob SHA256 mismatch")
	}
	combined := head + "\n\n" + string(content)
	return []byte(combined), nil
}
