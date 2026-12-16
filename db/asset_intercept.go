package db

import "time"

// AssetInterceptRule matches target assets rather than tool input. Global rules
// block; task rules may either block or define an allowlist.
type AssetInterceptRule struct {
	ID        int64      `json:"id"`
	Enabled   bool       `json:"enabled"`
	Action    string     `json:"action,omitempty"`
	Kind      string     `json:"kind"`
	Pattern   string     `json:"pattern"`
	Note      string     `json:"note"`
	Builtin   bool       `json:"builtin"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

const assetInterceptRuleCols = `id, enabled, kind, pattern, note, builtin, expires_at, created_at, updated_at`
const taskInterceptRuleCols = `id, task_id, enabled, action, kind, pattern, note, expires_at, created_at, updated_at`

func scanAssetInterceptRule(row interface{ Scan(...any) error }) (AssetInterceptRule, error) {
	var r AssetInterceptRule
	err := row.Scan(&r.ID, &r.Enabled, &r.Kind, &r.Pattern, &r.Note, &r.Builtin, &r.ExpiresAt, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

func scanTaskInterceptRule(row interface{ Scan(...any) error }) (AssetInterceptRule, error) {
	var r AssetInterceptRule
	var taskID int64
	err := row.Scan(&r.ID, &taskID, &r.Enabled, &r.Action, &r.Kind, &r.Pattern, &r.Note, &r.ExpiresAt, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

func (d *DB) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	rows, err := d.Query(`SELECT ` + assetInterceptRuleCols + ` FROM asset_intercept_rules ORDER BY builtin DESC,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetInterceptRule{}
	for rows.Next() {
		r, err := scanAssetInterceptRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) CreateAssetInterceptRule(kind, pattern, note string, enabled bool, expiresAt *time.Time) (AssetInterceptRule, error) {
	return scanAssetInterceptRule(d.QueryRow(`INSERT INTO asset_intercept_rules(enabled,kind,pattern,note,builtin,expires_at) VALUES ($1,$2,$3,$4,false,$5) RETURNING `+assetInterceptRuleCols, enabled, kind, pattern, note, expiresAt))
}

func (d *DB) UpdateAssetInterceptRule(id int64, kind, pattern, note string, enabled bool, expiresAt *time.Time) (AssetInterceptRule, error) {
	return scanAssetInterceptRule(d.QueryRow(`UPDATE asset_intercept_rules SET enabled=$2,kind=$3,pattern=$4,note=$5,expires_at=$6 WHERE id=$1 RETURNING `+assetInterceptRuleCols, id, enabled, kind, pattern, note, expiresAt))
}

func (d *DB) DeleteAssetInterceptRule(id int64) error {
	_, err := d.Exec(`DELETE FROM asset_intercept_rules WHERE id=$1`, id)
	return err
}

func (d *DB) ToggleAssetInterceptRule(id int64, enabled bool) error {
	_, err := d.Exec(`UPDATE asset_intercept_rules SET enabled=$2 WHERE id=$1`, id, enabled)
	return err
}

func (s *AssetStore) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	return s.db.ListAssetInterceptRules()
}

func (s *AssetStore) ListTaskInterceptRules(taskID int64) ([]AssetInterceptRule, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT `+taskInterceptRuleCols+` FROM task_intercept_rules WHERE task_id=$1 ORDER BY action,id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetInterceptRule{}
	for rows.Next() {
		r, err := scanTaskInterceptRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *AssetStore) TaskInterceptRulesSplit(taskID int64) (block, allow []AssetInterceptRule, err error) {
	rules, err := s.ListTaskInterceptRules(taskID)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range rules {
		if r.Action == "allow" {
			allow = append(allow, r)
		} else {
			block = append(block, r)
		}
	}
	return block, allow, nil
}

func normalizeRuleAction(action string) string {
	if action == "allow" {
		return "allow"
	}
	return "block"
}

func (s *AssetStore) CreateTaskInterceptRule(taskID int64, action, kind, pattern, note string, enabled bool, expiresAt *time.Time) (AssetInterceptRule, error) {
	return scanTaskInterceptRule(s.db.QueryRow(`INSERT INTO task_intercept_rules(task_id,enabled,action,kind,pattern,note,expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING `+taskInterceptRuleCols,
		taskID, enabled, normalizeRuleAction(action), kind, pattern, note, expiresAt))
}

func (s *AssetStore) UpdateTaskInterceptRule(taskID, ruleID int64, action, kind, pattern, note string, enabled bool, expiresAt *time.Time) (AssetInterceptRule, error) {
	return scanTaskInterceptRule(s.db.QueryRow(`UPDATE task_intercept_rules SET enabled=$3,action=$4,kind=$5,pattern=$6,note=$7,expires_at=$8 WHERE id=$1 AND task_id=$2 RETURNING `+taskInterceptRuleCols,
		ruleID, taskID, enabled, normalizeRuleAction(action), kind, pattern, note, expiresAt))
}

func (s *AssetStore) DeleteTaskInterceptRule(taskID, ruleID int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM task_intercept_rules WHERE id=$1 AND task_id=$2`, ruleID, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *AssetStore) ToggleTaskInterceptRule(taskID, ruleID int64, enabled bool) error {
	_, err := s.db.Exec(`UPDATE task_intercept_rules SET enabled=$3 WHERE id=$1 AND task_id=$2`, ruleID, taskID, enabled)
	return err
}
