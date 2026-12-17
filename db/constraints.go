package db

import (
	"fmt"
	"strings"
	"time"
)

// Constraint is one operator-authored operation boundary for a task.
type Constraint struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"`
	Text      string    `json:"text"`
	Origin    string    `json:"origin,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *ExplorationStore) ListConstraints() ([]Constraint, error) {
	rows, err := s.db.Query(`SELECT id,kind,text,COALESCE(origin,''),created_at FROM task_constraints WHERE exploration_id=$1 ORDER BY (kind='deny'),id`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Constraint{}
	for rows.Next() {
		var c Constraint
		if err := rows.Scan(&c.ID, &c.Kind, &c.Text, &c.Origin, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *ExplorationStore) AddConstraint(kind, text, origin string) (int64, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("constraint kind must be allow or deny")
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, fmt.Errorf("constraint text must not be empty")
	}
	if origin == "" {
		origin = "system"
	}
	var id int64
	err := s.db.QueryRow(`INSERT INTO task_constraints(exploration_id,kind,text,origin) VALUES ($1,$2,$3,$4) RETURNING id`, s.expID, kind, text, origin).Scan(&id)
	return id, err
}

func (s *ExplorationStore) UpdateConstraint(id int64, kind, text string) error {
	if kind != "allow" && kind != "deny" {
		return fmt.Errorf("constraint kind must be allow or deny")
	}
	if strings.TrimSpace(text) == "" {
		return fmt.Errorf("constraint text must not be empty")
	}
	res, err := s.db.Exec(`UPDATE task_constraints SET kind=$1,text=$2,updated_at=now() WHERE id=$3 AND exploration_id=$4`, kind, strings.TrimSpace(text), id, s.expID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("constraint %d not found in this task", id)
	}
	return nil
}

func (s *ExplorationStore) DeleteConstraint(id int64) error {
	res, err := s.db.Exec(`DELETE FROM task_constraints WHERE id=$1 AND exploration_id=$2`, id, s.expID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("constraint %d not found in this task", id)
	}
	return nil
}
