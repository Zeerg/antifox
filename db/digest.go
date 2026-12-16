package db

// Persistence for lossless cold-graph presentation compaction. Real nodes and
// causal edges are never removed. Digest nodes and their derived covers edges
// are an additional, reversible view over that canonical graph.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
)

func (s *ExplorationStore) BumpRound() (int64, error) {
	var round int64
	err := s.db.QueryRow(`UPDATE explorations SET round_no=round_no+1 WHERE id=$1 RETURNING round_no`, s.expID).Scan(&round)
	if err != nil {
		return 0, fmt.Errorf("bump planner round for exploration %d: %w", s.expID, err)
	}
	return round, nil
}

func (s *ExplorationStore) RoundNo() (int64, error) {
	var round int64
	err := s.db.QueryRow(`SELECT round_no FROM explorations WHERE id=$1`, s.expID).Scan(&round)
	if err != nil {
		return 0, fmt.Errorf("read planner round for exploration %d: %w", s.expID, err)
	}
	return round, nil
}

// ColdStamps returns every foldable node, using nil for an unstamped/hot node.
func (s *ExplorationStore) ColdStamps() (map[int64]*int64, error) {
	rows, err := s.db.Query(`SELECT id, cold_since_round FROM exploration_nodes
		WHERE exploration_id=$1 AND kind IN ('intent','fact')`, s.expID)
	if err != nil {
		return nil, fmt.Errorf("load cold stamps for exploration %d: %w", s.expID, err)
	}
	defer rows.Close()
	out := map[int64]*int64{}
	for rows.Next() {
		var id int64
		var since sql.NullInt64
		if err := rows.Scan(&id, &since); err != nil {
			return nil, fmt.Errorf("scan cold stamp for exploration %d: %w", s.expID, err)
		}
		if since.Valid {
			value := since.Int64
			out[id] = &value
		} else {
			out[id] = nil
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate cold stamps for exploration %d: %w", s.expID, err)
	}
	return out, nil
}

type StampOp struct {
	ID    int64
	Set   bool
	Round int64
}

func (s *ExplorationStore) ApplyStampOps(ops []StampOp) error {
	if len(ops) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin cold stamp update for exploration %d: %w", s.expID, err)
	}
	defer tx.Rollback()
	for _, op := range ops {
		if op.Set {
			_, err = tx.Exec(`UPDATE exploration_nodes SET cold_since_round=$1
				WHERE id=$2 AND exploration_id=$3 AND kind IN ('intent','fact')`, op.Round, op.ID, s.expID)
		} else {
			_, err = tx.Exec(`UPDATE exploration_nodes SET cold_since_round=NULL
				WHERE id=$1 AND exploration_id=$2`, op.ID, s.expID)
		}
		if err != nil {
			return fmt.Errorf("apply cold stamp to node %d in exploration %d: %w", op.ID, s.expID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit cold stamps for exploration %d: %w", s.expID, err)
	}
	return nil
}

func (s *ExplorationStore) ContentVersions() (map[int64]int, error) {
	rows, err := s.db.Query(`SELECT id, content_version FROM exploration_nodes WHERE exploration_id=$1`, s.expID)
	if err != nil {
		return nil, fmt.Errorf("load content versions for exploration %d: %w", s.expID, err)
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var version int
		if err := rows.Scan(&id, &version); err != nil {
			return nil, fmt.Errorf("scan content version for exploration %d: %w", s.expID, err)
		}
		out[id] = version
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate content versions for exploration %d: %w", s.expID, err)
	}
	return out, nil
}

func (s *ExplorationStore) ActiveDigests() ([]*Node, error) {
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
		WHERE exploration_id=$1 AND kind=$2 AND state=$3 ORDER BY id`, s.expID, KindDigest, StateDigestActive)
	if err != nil {
		return nil, fmt.Errorf("list active digests for exploration %d: %w", s.expID, err)
	}
	defer rows.Close()
	nodes, err := scanNodes(rows)
	if err != nil {
		return nil, fmt.Errorf("scan active digests for exploration %d: %w", s.expID, err)
	}
	return nodes, nil
}

// DigestWrite is one prepared digest plus its member set for an atomic
// replacement batch.
type DigestWrite struct {
	Payload   map[string]any
	MemberIDs []int64
}

func (s *ExplorationStore) insertDigestTx(tx *sql.Tx, payload map[string]any, memberIDs []int64) (int64, error) {
	if len(memberIDs) == 0 {
		return 0, fmt.Errorf("add digest to exploration %d: no members", s.expID)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("encode digest for exploration %d: %w", s.expID, err)
	}
	seen := map[int64]bool{}
	for _, member := range memberIDs {
		if member <= 0 || seen[member] {
			return 0, fmt.Errorf("add digest to exploration %d: invalid or duplicate member %d", s.expID, member)
		}
		seen[member] = true
		var kind string
		err := tx.QueryRow(`SELECT kind FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, member, s.expID).Scan(&kind)
		if err != nil {
			return 0, fmt.Errorf("validate digest member %d in exploration %d: %w", member, s.expID, err)
		}
		if kind != KindFact && kind != KindIntent {
			return 0, fmt.Errorf("add digest to exploration %d: member %d has non-foldable kind %q", s.expID, member, kind)
		}
		var covering int64
		err = tx.QueryRow(`SELECT d.id FROM exploration_edges e
			JOIN exploration_nodes d ON d.id=e.src_id AND d.exploration_id=e.exploration_id
			WHERE e.exploration_id=$1 AND e.dst_id=$2 AND e.rel=$3 AND d.kind=$4 AND d.state=$5
			LIMIT 1`, s.expID, member, RelCovers, KindDigest, StateDigestActive).Scan(&covering)
		if err == nil {
			return 0, fmt.Errorf("add digest to exploration %d: member %d is already covered by digest %d", s.expID, member, covering)
		}
		if err != sql.ErrNoRows {
			return 0, fmt.Errorf("check coverage for member %d in exploration %d: %w", member, s.expID, err)
		}
	}

	var id int64
	if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
		VALUES ($1,$2,$3,0,$4,'compactor') RETURNING id`, s.expID, KindDigest, string(raw), StateDigestActive).Scan(&id); err != nil {
		return 0, fmt.Errorf("insert digest into exploration %d: %w", s.expID, err)
	}
	for _, member := range memberIDs {
		if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
			VALUES ($1,$2,$3,$4)`, s.expID, id, RelCovers, member); err != nil {
			return 0, fmt.Errorf("link digest %d to member %d: %w", id, member, err)
		}
	}
	return id, nil
}

// AddDigest atomically validates and writes a digest plus its covers edges.
// The per-exploration advisory transaction lock prevents two compactor
// instances from folding the same member concurrently after an LLM rebuild.
func (s *ExplorationStore) AddDigest(payload map[string]any, memberIDs []int64) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("begin digest insert for exploration %d: %w", s.expID, err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, s.expID); err != nil {
		return 0, fmt.Errorf("lock digest writes for exploration %d: %w", s.expID, err)
	}
	id, err := s.insertDigestTx(tx, payload, memberIDs)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit digest for exploration %d: %w", s.expID, err)
	}
	return id, nil
}

// ReplaceDigests atomically retires stale digests and installs their
// replacements. If any replacement fails validation, the transaction rolls
// back and the previous active digests remain intact.
func (s *ExplorationStore) ReplaceDigests(stale []int64, additions []DigestWrite) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin digest replacement for exploration %d: %w", s.expID, err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, s.expID); err != nil {
		return fmt.Errorf("lock digest writes for exploration %d: %w", s.expID, err)
	}
	for _, id := range stale {
		if _, err := tx.Exec(`DELETE FROM exploration_edges
			WHERE exploration_id=$1 AND src_id=$2 AND rel=$3`, s.expID, id, RelCovers); err != nil {
			return fmt.Errorf("remove covers for digest %d: %w", id, err)
		}
		if _, err := tx.Exec(`UPDATE exploration_nodes SET state=$1
			WHERE id=$2 AND exploration_id=$3 AND kind=$4`, StateDigestSuperseded, id, s.expID, KindDigest); err != nil {
			return fmt.Errorf("supersede digest %d: %w", id, err)
		}
	}
	for _, addition := range additions {
		if _, err := s.insertDigestTx(tx, addition.Payload, addition.MemberIDs); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit digest replacement for exploration %d: %w", s.expID, err)
	}
	return nil
}

// CoveredMembers maps each member to one active digest. The lowest digest id
// wins deterministically if an old database already contains duplicate covers.
func (s *ExplorationStore) CoveredMembers() (map[int64]int64, error) {
	rows, err := s.db.Query(`SELECT e.dst_id, e.src_id FROM exploration_edges e
		JOIN exploration_nodes d ON d.id=e.src_id AND d.exploration_id=e.exploration_id
		JOIN exploration_nodes member ON member.id=e.dst_id AND member.exploration_id=e.exploration_id
		WHERE e.exploration_id=$1 AND e.rel=$2 AND d.kind=$3 AND d.state=$4
		  AND member.state <> 'deleted' AND NOT (member.kind='fact' AND member.state='origin')
		ORDER BY e.src_id`, s.expID, RelCovers, KindDigest, StateDigestActive)
	if err != nil {
		return nil, fmt.Errorf("load covered members for exploration %d: %w", s.expID, err)
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var member, digest int64
		if err := rows.Scan(&member, &digest); err != nil {
			return nil, fmt.Errorf("scan covered member for exploration %d: %w", s.expID, err)
		}
		if _, exists := out[member]; !exists {
			out[member] = digest
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate covered members for exploration %d: %w", s.expID, err)
	}
	return out, nil
}

func (s *ExplorationStore) DigestMembers(digestID int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT dst_id FROM exploration_edges
		WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 ORDER BY dst_id`, s.expID, digestID, RelCovers)
	if err != nil {
		return nil, fmt.Errorf("list members for digest %d: %w", digestID, err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan member for digest %d: %w", digestID, err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate members for digest %d: %w", digestID, err)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids, nil
}

// SupersedeDigests retires the derived view but retains the digest node and its
// payload. Original members and all evidence/causal edges remain untouched.
func (s *ExplorationStore) SupersedeDigests(ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin digest supersession for exploration %d: %w", s.expID, err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, s.expID); err != nil {
		return fmt.Errorf("lock digest writes for exploration %d: %w", s.expID, err)
	}
	for _, id := range ids {
		if _, err := tx.Exec(`DELETE FROM exploration_edges
			WHERE exploration_id=$1 AND src_id=$2 AND rel=$3`, s.expID, id, RelCovers); err != nil {
			return fmt.Errorf("remove covers for digest %d: %w", id, err)
		}
		if _, err := tx.Exec(`UPDATE exploration_nodes SET state=$1
			WHERE id=$2 AND exploration_id=$3 AND kind=$4`, StateDigestSuperseded, id, s.expID, KindDigest); err != nil {
			return fmt.Errorf("supersede digest %d: %w", id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit digest supersession for exploration %d: %w", s.expID, err)
	}
	return nil
}
