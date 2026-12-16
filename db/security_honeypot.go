package db

import (
	"encoding/json"
	"fmt"
	"strings"

	"antifox/security/policy"
)

// HoneypotAssessments loads only explicit structured metadata; arbitrary page
// prose is never promoted into a reputation signal.
func (d *DB) HoneypotAssessments() (map[string]policy.HoneypotMetadata, error) {
	rows, err := d.Query(`SELECT COALESCE(domain,''),COALESCE(ip,''),COALESCE(url,''),extra->'honeypot' FROM assets WHERE extra ? 'honeypot'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]policy.HoneypotMetadata{}
	for rows.Next() {
		var domain, ip, rawURL string
		var raw []byte
		if err := rows.Scan(&domain, &ip, &rawURL, &raw); err != nil {
			return nil, err
		}
		var metadata policy.HoneypotMetadata
		if err := json.Unmarshal(raw, &metadata); err != nil {
			return nil, fmt.Errorf("invalid honeypot metadata for %q: %w", firstAssetLabel(domain, ip, rawURL), err)
		}
		if len(metadata.Signals) == 0 {
			return nil, fmt.Errorf("honeypot metadata for %q has no signals", firstAssetLabel(domain, ip, rawURL))
		}
		for _, target := range []string{domain, ip, normalizeURL(rawURL)} {
			if target = strings.ToLower(strings.TrimSpace(target)); target != "" {
				out[target] = metadata
			}
		}
	}
	return out, rows.Err()
}

func firstAssetLabel(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return "unknown asset"
}
